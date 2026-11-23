package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/spire-uem/spire-uem/internal/db"
	"github.com/spire-uem/spire-uem/internal/types"
)

func quarantineTestRepo(t *testing.T) *db.Repository {
	t.Helper()
	conn := os.Getenv("SPIRE_TEST_DB_URL")
	if conn == "" {
		conn = "postgres://spire:spirepassword@localhost:5433/spire_uem?sslmode=disable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, conn)
	if err != nil {
		t.Skipf("skipping: no postgres: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skipf("skipping: postgres ping failed: %v", err)
	}
	t.Cleanup(pool.Close)
	_ = db.RunMigrations(context.Background(), pool, "../../migrations")
	return db.NewRepository(pool)
}

// connectDevice registers a live socket for deviceID on h and returns the device's end.
func connectDevice(t *testing.T, h *GatewayHub, deviceID string) *websocket.Conn {
	t.Helper()
	ready := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := &clientConn{deviceID: deviceID, conn: conn, closed: make(chan struct{})}
		h.mu.Lock()
		h.clients[deviceID] = c
		h.mu.Unlock()
		close(ready)
		<-c.closed
	}))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	<-ready
	return conn
}

// pushedCommands reads every frame the device receives and yields each pushed command.
// One reader for the whole test: a gorilla websocket read that times out cannot be retried.
func pushedCommands(conn *websocket.Conn) <-chan string {
	out := make(chan string, 8)
	go func() {
		for {
			var f types.GatewayFrame
			if err := conn.ReadJSON(&f); err != nil {
				return
			}
			var p types.CommandPushPayload
			_ = json.Unmarshal(f.Payload, &p)
			out <- p.Command
		}
	}()
	return out
}

func readPushedCommand(ch <-chan string, wait time.Duration) (string, bool) {
	select {
	case c := <-ch:
		return c, true
	case <-time.After(wait):
		return "", false
	}
}

// A live push to a quarantined device delivers only incident-response commands; anything
// else is not written to the socket and stays QUEUED. The routed-push delivery path on the
// owning instance applies the same rule.
func TestPushCommand_HeldWhileQuarantined(t *testing.T) {
	repo := quarantineTestRepo(t)
	ctx := context.Background()
	hw := "gw-quar-" + time.Now().Format("150405.000000000")
	dev, _, err := repo.GetOrCreateDevice(ctx, hw, hw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.ApproveDevice(ctx, dev.ID); err != nil {
		t.Fatal(err)
	}

	h := newTestHub()
	h.repo = repo
	pushed := pushedCommands(connectDevice(t, h, dev.ID))

	if _, _, err := repo.CreateQuarantine(ctx, dev.ID, "test", "tester", types.QuarantineSourceManual); err != nil {
		t.Fatal(err)
	}

	shell, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, "id -u")
	if h.PushCommand(ctx, dev.ID, types.CommandDTO{ID: shell.ID, Command: shell.Command}) {
		t.Fatal("PushCommand reported delivery of a shell command to a quarantined device")
	}
	routed, _ := json.Marshal(types.CommandPushPayload{ID: shell.ID, Command: shell.Command})
	if h.deliverLocalFrame(routeKindCommandPush, dev.ID, routed) {
		t.Fatal("routed push delivered a shell command to a quarantined device")
	}
	if cmd, ok := readPushedCommand(pushed, 300*time.Millisecond); ok {
		t.Fatalf("quarantined device received %q", cmd)
	}
	cmds, _ := repo.ListDeviceCommands(ctx, dev.ID)
	for _, c := range cmds {
		if c.ID == shell.ID && c.Status != "QUEUED" {
			t.Fatalf("held command status = %s, want QUEUED", c.Status)
		}
	}

	lock := types.ActionDirectivePrefix + `{"kind":"LOCK"}`
	lockCmd, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, lock)
	if !h.PushCommand(ctx, dev.ID, types.CommandDTO{ID: lockCmd.ID, Command: lock}) {
		t.Fatal("lock was not pushed to a quarantined device")
	}
	if cmd, ok := readPushedCommand(pushed, 2*time.Second); !ok || cmd != lock {
		t.Fatalf("device received %q (ok=%v), want the lock directive", cmd, ok)
	}

	// After release the shell command goes through.
	if _, err := repo.ReleaseQuarantine(ctx, dev.ID, "tester", "ok"); err != nil {
		t.Fatal(err)
	}
	if !h.PushCommand(ctx, dev.ID, types.CommandDTO{ID: shell.ID, Command: shell.Command}) {
		t.Fatal("shell command not pushed after release")
	}
	if cmd, ok := readPushedCommand(pushed, 2*time.Second); !ok || cmd != shell.Command {
		t.Fatalf("device received %q (ok=%v) after release", cmd, ok)
	}
}
