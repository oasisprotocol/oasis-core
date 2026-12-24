package sandbox

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/oasisprotocol/oasis-core/go/common/pubsub"
	cmSync "github.com/oasisprotocol/oasis-core/go/common/sync"
)

func TestStopAlwaysNotifies(t *testing.T) {
	h := &sandboxHost{
		startOne: cmSync.NewOne(),
		notifier: pubsub.NewBroker(false),
	}
	evCh, sub := h.WatchEvents()
	defer sub.Close()

	// Simulate a manager with no more events to send. The first Stop joins it,
	// while the second finds it already gone.
	require.True(t, h.startOne.TryStart(func(ctx context.Context) { <-ctx.Done() }))
	for range 2 {
		h.Stop()
		select {
		case ev := <-evCh:
			require.NotNil(t, ev.Stopped)
		case <-time.After(time.Second):
			t.Fatal("Stop did not emit a stopped event")
		}
	}
}
