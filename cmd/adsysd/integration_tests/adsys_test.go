package adsys_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
	"github.com/ubuntu/adsys"
	"github.com/ubuntu/adsys/cmd/adsysd/client"
	"github.com/ubuntu/adsys/cmd/adsysd/daemon"
	"github.com/ubuntu/adsys/internal/authorizer"
	"github.com/ubuntu/adsys/internal/testutils"
	"google.golang.org/grpc"
)

const dockerSystemDaemonsImage = "ghcr.io/ubuntu/adsys/systemdaemons:0.1"

// daemonsStartupTimeout is how long we wait for the mock containers to expose
// their buses. It is deliberately generous: the containers are started in
// parallel and a loaded CI runner can take a while to get them all up.
const daemonsStartupTimeout = 90 * time.Second

var (
	rootProjectDir string
)

func TestMain(m *testing.M) {
	// The integration tests run the daemon against a guest-only smbd with no
	// real KDC, relying on libsmbclient falling back from kerberos to
	// anonymous. Newer Samba (>= 4.23) dropped that implicit fallback, so we
	// tell the daemon to skip kerberos entirely. This env var is only honored
	// by the daemon for tests and is propagated to re-exec'd helper processes.
	if err := os.Setenv("ADSYS_TESTS_WITHOUT_KERBEROS", "1"); err != nil {
		log.Fatalf("Setup: can't disable kerberos for tests: %v", err)
	}

	if os.Getenv("ADSYS_SKIP_INTEGRATION_TESTS") != "" {
		fmt.Println("Integration tests skipped as requested")
		return
	}

	// get root project directory with go.mod file
	p, err := os.Getwd()
	if err != nil {
		log.Fatalf("Setup: cant't get current working directory: %v", err)
	}
	for p != "/" {
		if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
			rootProjectDir = p
			break
		}
		p = filepath.Dir(p)
	}
	if rootProjectDir == "" {
		log.Fatalf("Setup: can't find project root directory")
	}

	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		defer testutils.IsolateDconfSystemProfiles()()

		flag.Parse()
		switch flag.Lookup("test.run").Value.String() {
		case "TestHelperProcessDconfIsolation", "^TestHelperProcessDconfIsolation$":
			// This regression test only needs parent-owned dconf isolation.
		default:
			// Start 2 containers running local polkitd with our policy (one for always yes, one for always no)
			defer runDaemons()()
			cwd, err := os.Getwd()
			if err != nil {
				log.Fatalf("Setup: can't get current working directory: %v", err)
			}
			defer testutils.SetupSmb(1446, filepath.Join(cwd, "testdata/AD/SYSVOL"))()
		}
	}

	m.Run()

	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		testutils.MergeCoverages()
	}
}

func TestStartAndStopDaemon(t *testing.T) {
	dbusAnswer(t, "polkit_yes")

	conf := createConf(t)
	quit := runDaemon(t, conf)
	quit()
}

func TestCommandsError(t *testing.T) {
	// No command is implemented, and so, they should all returns an error
	errorServer := adsys.UnimplementedServiceServer{}
	srv := grpc.NewServer(authorizer.WithUnixPeerCreds())
	adsys.RegisterServiceServer(srv, &errorServer)

	dir := t.TempDir()
	socket := filepath.Join(dir, "socket")
	go func() {
		lis, err := net.Listen("unix", socket)
		require.NoError(t, err, "Setup: Listen on unix socket failed")
		err = srv.Serve(lis)
		require.NoError(t, err, "Setup: Serving GRPC on unix socket failed")
	}()
	t.Cleanup(srv.Stop)
	time.Sleep(time.Second)
	confFile := filepath.Join(dir, "adsys.yaml")
	err := os.WriteFile(confFile, []byte(fmt.Sprintf(`
socket: %s`, socket)), 0600)
	require.NoError(t, err, "Setup: config file should be created")

	tests := map[string]struct {
		args []string
	}{
		"doc":                         {args: []string{"doc"}},
		"doc chapter":                 {args: []string{"doc", "chapter"}},
		"policy admx all":             {args: []string{"policy", "admx", "all"}},
		"policy applied":              {args: []string{"policy", "applied"}},
		"policy debug gpolist-script": {args: []string{"policy", "debug", "gpolist-script"}},
		"policy update":               {args: []string{"policy", "update"}},
		"policy purge":                {args: []string{"policy", "purge"}},
		"service cat":                 {args: []string{"service", "cat"}},
		"service status":              {args: []string{"service", "status"}},
		"service stop":                {args: []string{"service", "stop"}},
		"version":                     {args: []string{"version"}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err = runClient(t, confFile, tc.args...)
			require.Error(t, err, "command should fail")
		})
	}
}

type timeoutOnVersionServer struct {
	adsys.UnimplementedServiceServer
	clientCancelled bool
	callbackHandled chan struct{}
}

func (server *timeoutOnVersionServer) Version(_ *adsys.Empty, s adsys.Service_VersionServer) error {
	defer close(server.callbackHandled)
	select {
	case <-s.Context().Done():
		server.clientCancelled = true
	case <-time.After(5 * time.Second):
	}

	return nil
}

func TestCommandsTimeouts(t *testing.T) {
	tests := map[string]struct {
		timeout     int
		wantTimeout bool
	}{
		"Should timeout":  {timeout: 1, wantTimeout: true},
		"0 is no timeout": {timeout: 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// We only implement one command to test the client timeout functionality
			timeoutServer := timeoutOnVersionServer{callbackHandled: make(chan struct{})}
			srv := grpc.NewServer(authorizer.WithUnixPeerCreds())
			adsys.RegisterServiceServer(srv, &timeoutServer)

			dir := t.TempDir()
			socket := filepath.Join(dir, "socket")
			go func() {
				lis, err := net.Listen("unix", socket)
				require.NoError(t, err, "Setup: Listen on unix socket failed")
				err = srv.Serve(lis)
				require.NoError(t, err, "Setup: Serving GRPC on unix socket failed")
			}()
			defer srv.Stop()
			time.Sleep(time.Second)
			confFile := filepath.Join(dir, "adsys.yaml")
			err := os.WriteFile(confFile, []byte(fmt.Sprintf(`
socket: %s
client_timeout: %d`, socket, tc.timeout)), 0600)
			require.NoError(t, err, "Setup: config file should be created")

			_, err = runClient(t, confFile, "version")
			if tc.wantTimeout {
				require.Error(t, err, "command should fail due to timeout")
				<-timeoutServer.callbackHandled
				require.True(t, timeoutServer.clientCancelled, "server should have got timeout request")
			} else {
				require.NoError(t, err, "command should not fail as there is no timeout")
				<-timeoutServer.callbackHandled
				require.False(t, timeoutServer.clientCancelled, "server should have not got a timeout request")
			}
		})
	}
}

// Option represents an optional function to change the winbind backend.
type confOption func(*confOptions)

type confOptions struct {
	adsysDir           string
	backend            string
	detectCachedTicket bool
	certEnrollment     string
}

func confWithAdsysDir(adsysDir string) confOption {
	return func(o *confOptions) {
		o.adsysDir = adsysDir
	}
}

func confWithBackend(backend string) confOption {
	return func(o *confOptions) {
		o.backend = backend
	}
}

func confDetectCachedTicket(detectCachedTicket bool) confOption {
	return func(o *confOptions) {
		o.detectCachedTicket = detectCachedTicket
	}
}

func confWithCertEnrollment(method string) confOption {
	return func(o *confOptions) {
		o.certEnrollment = method
	}
}

// createConf generates an adsys configuration in a temporary directory
// It will use adsysDir for socket, cache and run dir if provided.
func createConf(t *testing.T, opts ...confOption) (conf string) {
	t.Helper()

	// defaults
	args := confOptions{
		adsysDir: t.TempDir(),
		backend:  "sssd",
	}

	// applied options
	for _, o := range opts {
		o(&args)
	}

	// Create config
	confFile := filepath.Join(args.adsysDir, "adsys.yaml")
	confData := []byte(fmt.Sprintf(`
# Service and client configuration
verbose: 2
socket: %[1]s/socket

# Service only configuration
cache_dir: %[1]s/cache
state_dir: %[1]s/lib
run_dir: %[1]s/run
service_timeout: 30

# Backend selection: sssd (default) or winbind
ad_backend: %[2]s

# SSSd configuration
sssd:
  config: testdata/sssd-configs/sssd.conf-example.com
  cache_dir: %[1]s/sss_cache

# Those are more for tests
dconf_dir: %[1]s/dconf
sudoers_dir: %[1]s/sudoers.d
policykit_dir: %[1]s/polkit-1
apparmor_dir: %[1]s/apparmor.d/adsys
apparmorfs_dir: %[1]s/apparmorfs
systemunit_dir: %[1]s/systemd/system
global_trust_dir: %[1]s/share/ca-certificates

detect_cached_ticket: %[3]t
`, args.adsysDir, args.backend, args.detectCachedTicket))

	testutils.WriteFile(t, confFile, confData, os.ModePerm)
	if args.certEnrollment != "" {
		f, err := os.OpenFile(confFile, os.O_APPEND|os.O_WRONLY, 0600)
		require.NoError(t, err, "Setup: should open config to append certificate enrollment")
		_, err = fmt.Fprintf(f, "\ncertificate_enrollment: %s\n", args.certEnrollment)
		require.NoError(t, err, "Setup: should append certificate enrollment to config")
		require.NoError(t, f.Close(), "Setup: should close config after appending")
	}
	require.NoError(t, os.MkdirAll(filepath.Join(args.adsysDir, "dconf"), 0750), "Setup: should create dconf dir")
	// Don’t create empty dirs for sudo and polkit: todo: same for dconf?

	return confFile
}

// runDaemon starts the adsys daemon lifecycle.
// It returns a quit() function.
func runDaemon(t *testing.T, conf string) (quit func()) {
	t.Helper()

	var wg sync.WaitGroup
	d := daemon.New()
	changeAppArgs(t, d, conf)
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := d.Run()
		require.NoError(t, err, "daemon should exit with no error")
	}()

	d.WaitReady()
	time.Sleep(10 * time.Millisecond)

	return func() {
		done := make(chan struct{})
		go func() {
			d.Quit()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("daemon should have stopped within second")
		}

		wg.Wait()
	}
}

// runClient instantiates a client using conf from the given args.
// It returns the stdout content and error from client.
func runClient(t *testing.T, conf string, args ...string) (stdout string, err error) {
	t.Helper()

	c := client.New()
	changeAppArgs(t, c, conf, args...)

	// capture stdout
	r, w, err := os.Pipe()
	require.NoError(t, err, "Setup: pipe shouldn’t fail")
	orig := os.Stdout
	os.Stdout = w

	err = c.Run()

	// restore and collect
	os.Stdout = orig
	w.Close()
	var out bytes.Buffer
	_, errCopy := io.Copy(&out, r)
	require.NoError(t, errCopy, "Couldn’t copy stdout to buffer")

	return out.String(), err
}

type setterArgs interface {
	SetArgs(...string)
}

// changeAppArgs modifies the application Args for cobra to parse them successfully.
// Do not share the daemon or client passed to it, as cobra store it globally.
func changeAppArgs(t *testing.T, s setterArgs, conf string, args ...string) {
	t.Helper()

	newArgs := []string{"-vv"}
	if conf != "" {
		newArgs = append(newArgs, "-c", conf)
	}
	if args != nil {
		newArgs = append(newArgs, args...)
	}

	s.SetArgs(newArgs...)
}

var (
	dbusSockets     = make(map[string]string)
	dbusAnswerModes = []string{
		"polkit_yes",
		"polkit_no",
		"no_startup_time",
		"invalid_startup_time",
		"no_nextrefresh_time",
		"invalid_nextrefresh_time",
		"apply_proxy_fail",
		"no_proxy_object",

		// This values will only influence the session bus
		"gvfs_no_vfs_bus",
		"gvfs_list_info_fail",
		"gvfs_mount_loc_fail",
		"gvfs_anonymous_error",
	}
)

// runDaemons is a helper to start polkit, mock systemd and a system dbus session in multiple containers:
// - one giving all permissions to any actions, with a harcoded startup time and next refresh unit time.
// - one giving no permissions to every actions, with a harcoded startup time and next refresh unit time.
// - one having no startup time available.
// - one having an invalid startup time.
// - one having no refresh unit time available.
// - one having an invalid refresh unit time.
// The current branch .policy file is used.
// you can then select the correct daemon via the system dbus socket with systemAnswer().
// teardown will ensure the containers are stopped.
func runDaemons() (teardown func()) {
	r, err := rand.Int(rand.Reader, big.NewInt(999999))
	if err != nil {
		log.Fatalf("Setup: couldn't set a random name for docker container: %v", err)
	}
	containerName := fmt.Sprintf("adsys-tests-%06d", r.Int64())

	adsysActionsDir, err := filepath.Abs(filepath.Join(rootProjectDir, "internal/adsysservice/actions"))
	if err != nil {
		log.Fatalf("Setup: couldn't get absolute path for actions: %v", err)
	}
	// Use the checkout's mocks even when the image predates them.
	mockDir := filepath.Join(rootProjectDir, "cmd", "adsysd", "integration_tests", "systemdaemons")

	dir, err := os.MkdirTemp("/tmp", "adsys-dbus-daemons.*")
	if err != nil {
		log.Fatalf("Setup: failed to create temporary directory: %v", err)
	}

	answers := make(map[string]string)
	for _, mode := range dbusAnswerModes {
		answers[mode] = filepath.Join(dir, mode)
	}

	// The mock containers resolve the connecting user through the bind-mounted
	// /etc/passwd and /etc/group. When the tests run as a user that is only
	// known through NSS (e.g. an LDAP/SSSD user not present in the local files),
	// the container's D-Bus daemon can't resolve the UID and resets the
	// connection. Generate augmented databases that also contain the current
	// user and group so the mocks work regardless of the NSS backend.
	passwdFile := writeUserDatabase(dir, "passwd", "/etc/passwd")
	groupFile := writeUserDatabase(dir, "group", "/etc/group")

	var errsDocker error
	var errsDockerMu sync.Mutex
	// The container goroutines outlive this function, so reads and writes of
	// errsDocker must be synchronized.
	addDockerErr := func(err error) {
		errsDockerMu.Lock()
		defer errsDockerMu.Unlock()
		errsDocker = errors.Join(errsDocker, err)
	}
	dockerErr := func() error {
		errsDockerMu.Lock()
		defer errsDockerMu.Unlock()
		return errsDocker
	}

	var runWG sync.WaitGroup
	runDone := make(map[string]chan struct{}, len(answers))
	for answer := range answers {
		runDone[answer] = make(chan struct{})
	}
	for answer, socketDir := range answers {
		runWG.Add(1)

		go func(answer, socketDir string, done chan struct{}) {
			defer runWG.Done()
			defer close(done)

			// 24.04 introduced some polkit changes that make the daemon drop root privileges before executing. In order
			// to be able to connect to the bus and run polkitd, we need more permissions in the socket directory.
			//nolint:gosec
			if err := os.MkdirAll(socketDir, 0755); err != nil {
				addDockerErr(fmt.Errorf("Setup: can’t create %s socket directory: %w", answer, err))
				return
			}

			// #nosec G204: we control the name in tests
			cmd := exec.Command("docker",
				"run", "--rm", "--pid", "host",
				"--name", containerName+answer,
				"--entrypoint", "/mocks/run_daemons",
				"--volume", fmt.Sprintf("%s:/mocks:ro", mockDir),
				"--volume", fmt.Sprintf("%s:%s:ro", adsysActionsDir, "/usr/share/polkit-1/actions.orig"),
				"--volume", fmt.Sprintf("%s:/etc/group:ro", groupFile),
				"--volume", fmt.Sprintf("%s:/etc/passwd:ro", passwdFile),
				"--volume", fmt.Sprintf("%s:/dbus/", socketDir),
				dockerSystemDaemonsImage,
				answer,
			)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				if err == nil {
					err = errors.New("command returned without a process state")
				}
				addDockerErr(fmt.Errorf("Error running system daemons container named %q: %w\n%v", answer, err, string(out)))
				return
			}
			// Docker stop -t 0 will kill it anyway the container with exit code 143 or 137 in mantic (-t 0 does not work there)
			if exitCode := cmd.ProcessState.ExitCode(); exitCode > 0 && exitCode != 137 && exitCode != 143 {
				addDockerErr(fmt.Errorf("Error running system daemons container named %q:\nExit code: %d\n%v", answer, exitCode, string(out)))
			}
		}(answer, socketDir, runDone[answer])
	}

	for a, s := range answers {
		dbusSockets[a] = fmt.Sprintf("unix:path=%s", s)
	}

	// Wait for the polkit containers to be ready instead of hoping a fixed delay
	// is enough: a loaded machine may need much longer, and connecting to a bus
	// that is not listening yet fails the tests using it.
	stopContainers := func() error {
		var stopWG sync.WaitGroup
		stopErrors := make(chan error, len(answers))
		for answer := range answers {
			stopWG.Add(1)
			go func(answer string) {
				defer stopWG.Done()

				deadline := time.Now().Add(daemonsStartupTimeout)
				var lastErr error
				var lastOut string
				for {
					select {
					case <-runDone[answer]:
						return
					default:
					}
					if time.Now().After(deadline) {
						stopErr := fmt.Errorf("Teardown: can't stop system daemons container %q within %s", answer, daemonsStartupTimeout)
						if lastErr != nil {
							stopErr = fmt.Errorf("%w (last error: %w: %s)", stopErr, lastErr, lastOut)
						}
						stopErrors <- stopErr
						return
					}

					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					// #nosec G204: we control the args in tests
					out, err := exec.CommandContext(ctx, "docker", "stop", "-t", "0", containerName+answer).CombinedOutput()
					cancel()
					if err != nil {
						lastErr = err
						lastOut = string(out)
					}
					select {
					case <-runDone[answer]:
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}(answer)
		}

		stopWG.Wait()
		close(stopErrors)
		var stopErr error
		for err := range stopErrors {
			stopErr = errors.Join(stopErr, err)
		}
		if stopErr != nil {
			return stopErr
		}

		runWG.Wait()
		return dockerErr()
	}
	cleanup := func() error {
		stopErr := stopContainers()
		if stopErr != nil {
			stopErr = fmt.Errorf("can't stop system daemons containers: %w", stopErr)
		}
		if err := os.RemoveAll(dir); err != nil {
			err = fmt.Errorf("failed to delete temporary directory: %w", err)
			return errors.Join(stopErr, err)
		}
		return stopErr
	}

	if err := waitForDaemons(answers, dockerErr); err != nil {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup after setup failure: %w", cleanupErr))
		}
		log.Fatalf("Setup: %v", err)
	}

	return func() {
		if err := cleanup(); err != nil {
			log.Fatalf("Teardown: %v", err)
		}
	}
}

// waitForDaemons blocks until every mock container is ready to serve requests,
// or until daemonsStartupTimeout elapses. It fails early if a container reported
// a startup error in the meantime.
func waitForDaemons(answers map[string]string, dockerErr func() error) error {
	deadline := time.Now().Add(daemonsStartupTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	for answer, socketDir := range answers {
		for {
			err := daemonsReady(ctx, socketDir)
			if err == nil {
				break
			}

			if dockerErrs := dockerErr(); dockerErrs != nil {
				return fmt.Errorf("docker errors while waiting for the %q daemons: %w", answer, dockerErrs)
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%q daemons not ready after %s: %w", answer, daemonsStartupTimeout, err)
			}

			time.Sleep(100 * time.Millisecond)
		}
	}

	if dockerErrs := dockerErr(); dockerErrs != nil {
		return fmt.Errorf("docker errors while waiting for daemon readiness: %w", dockerErrs)
	}

	return nil
}

// daemonsReady reports whether the mock daemons exposed in socketDir can serve
// requests: both buses must accept connections and polkitd must have claimed its
// name on the system bus, as it is started after them.
func daemonsReady(ctx context.Context, socketDir string) error {
	systemSocket := filepath.Join(socketDir, "system_bus_socket")
	for _, socket := range []string{systemSocket, filepath.Join(socketDir, "session_bus_socket")} {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return err
		}
		_ = conn.Close()
	}

	netConn, err := (&net.Dialer{}).DialContext(ctx, "unix", systemSocket)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := netConn.SetDeadline(deadline); err != nil {
			_ = netConn.Close()
			return fmt.Errorf("set D-Bus readiness deadline: %w", err)
		}
	}

	conn, err := dbus.NewConn(netConn, dbus.WithContext(ctx))
	if err != nil {
		_ = netConn.Close()
		return fmt.Errorf("create D-Bus connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Auth(nil); err != nil {
		return fmt.Errorf("authenticate D-Bus connection: %w", err)
	}
	if err := conn.Hello(); err != nil {
		return fmt.Errorf("complete D-Bus handshake: %w", err)
	}

	var names []string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.ListNames", 0).Store(&names); err != nil {
		return err
	}
	if !slices.Contains(names, "org.freedesktop.PolicyKit1") {
		return errors.New("polkitd has not claimed its name on the system bus yet")
	}

	return nil
}

// writeUserDatabase copies the host NSS database file (/etc/passwd or /etc/group)
// into dir and ensures the current user and group are present so that the mock
// containers can resolve the connecting UID even when it is only provided through
// NSS (e.g. an LDAP/SSSD user not listed in the local files). It returns the path
// to the generated file.
func writeUserDatabase(dir, name, src string) string {
	content, err := os.ReadFile(src)
	if err != nil {
		log.Fatalf("Setup: can't read %s: %v", src, err)
	}

	// Resolve the current user (passwd) or group (group) entry through NSS and
	// append it if it isn't already provided by the local file.
	var id, entry string
	switch name {
	case "passwd":
		id = strconv.Itoa(os.Getuid())
	case "group":
		id = strconv.Itoa(os.Getgid())
	}

	// #nosec G204: name and id are controlled by the test.
	out, err := exec.Command("getent", name, id).Output()
	if err == nil {
		entry = strings.TrimSpace(string(out))
	}
	// Only append when getent returned a well-formed entry (field:...); a
	// missing ':' means an unexpected format, so skip rather than slice blindly.
	if colon := strings.Index(entry, ":"); entry != "" && colon != -1 {
		field := entry[:colon+1]
		if !bytes.Contains(content, []byte("\n"+field)) && !bytes.HasPrefix(content, []byte(field)) {
			if len(content) > 0 && content[len(content)-1] != '\n' {
				content = append(content, '\n')
			}
			content = append(content, []byte(entry+"\n")...)
		}
	}

	dest := filepath.Join(dir, name)
	//nolint:gosec // G306: mirrors the world-readable 0644 of /etc/passwd and /etc/group that nss_wrapper consumers expect
	if err := os.WriteFile(dest, content, 0644); err != nil {
		log.Fatalf("Setup: can't write %s database: %v", name, err)
	}
	return dest
}

// dbusAnswer will flip to which polkit and systemd mock to communicate to:
// - yes for polkit always authorizing our actions, with a harcoded startup time and next refresh unit time.
// - no for polkit always denying our actions, with a harcoded startup time and next refresh unit time.
// - one having no startup time available.
// - one having an invalid startup time.
// - one having no refresh unit time available.
// - one having an invalid refresh unit time.
// Note that this modify the environment variable, and so, tests using them can’t run in parallel.
// The environment is restored when the test ends.
func dbusAnswer(t *testing.T, answer string) {
	t.Helper()

	if answer == "" {
		return
	}

	var socket string
	socket, ok := dbusSockets[answer]
	if !ok {
		t.Fatalf("Setup: unknown daemon answer to support: %q", answer)
	}

	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", filepath.Join(socket, "system_bus_socket"))
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", filepath.Join(socket, "session_bus_socket"))
}

type runner interface {
	Run() error
}

func TestExecuteCommand(_ *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	defer os.Exit(0)

	args := os.Args
	for len(args) > 0 {
		if args[0] != "--" {
			args = args[1:]
			continue
		}
		args = args[1:]
		break
	}

	// let cobra knows what we want to execute
	os.Args = args

	var app runner
	switch args[0] {
	case "adsysctl":
		app = client.New()
	case "adsysd":
		app = daemon.New()
	default:
		fmt.Fprintf(os.Stderr, "UNKNOWN command: %s", args[0])
		os.Exit(1)
	}

	if err := app.Run(); err != nil {
		fmt.Fprint(os.Stderr, err)
		os.Exit(1)
	}
}

var testCmdName = os.Args[0]

func TestHelperProcessDconfIsolation(t *testing.T) {
	profileDir := os.Getenv("ADSYS_TESTS_DCONF_PROFILE_DATA_DIRS")
	require.NotEmpty(t, profileDir, "Parent must set up dconf profile isolation")
	require.DirExists(t, profileDir)

	tmpDir := t.TempDir()
	// #nosec G204 G702: re-execute this test binary with fixed arguments.
	cmd := exec.Command(os.Args[0], "-test.run=TestExecuteCommand", "--", "adsysctl", "--help")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "TMPDIR="+tmpDir)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "Helper failed: %s", out)

	entries, err := os.ReadDir(tmpDir)
	require.NoError(t, err)
	require.Empty(t, entries, "Helper must inherit profile isolation without creating temporary directories")
}

func startCmd(t *testing.T, wait bool, args ...string) (out func() string, stop func(), err error) {
	t.Helper()

	cmdArgs := []string{"env", "GO_WANT_HELPER_PROCESS=1", testCmdName, "-test.run=TestExecuteCommand", "--"}
	cmdArgs = append(cmdArgs, args...)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	// #nosec G204: this is only for tests, under controlled args
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)

	var b bytes.Buffer
	cmd.Stdout = &b
	cmd.Stderr = &b

	err = cmd.Start()
	if wait {
		err := cmd.Wait()
		cancel()
		return func() string { return b.String() }, func() {}, err
	}

	return func() string { return b.String() },
		func() {
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal("Failed to kill process: ", err)
			}
			_ = cmd.Wait()
			cancel()
		}, err
}
