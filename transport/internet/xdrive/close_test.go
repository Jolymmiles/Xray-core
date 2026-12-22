package xdrive

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// slotPair opens a connection whose peer the test plays through the files.
func (d *fakeDrive) slotPair(t *testing.T) *Conn {
	s := d.storage(t).session().(*driveStorage)
	p := paramsForStorage(&Config{}, s)
	write := slotTable{Slots: []string{"w0", "w1"}, Watermark: "w", name: "streams/s/s2c"}
	read := slotTable{Slots: []string{"r0", "r1"}, Watermark: "r", name: "streams/s/c2s"}
	return newSlotConn(context.Background(), s, write, read, p, nil, nil, func() {})
}

func (d *fakeDrive) send(f slotFrame) {
	f.ack.Seq = -1
	d.set([]string{"r0", "r1"}[f.seq%2], base64.StdEncoding.EncodeToString(f.wireBytes()))
}

// What the peer still sends is discarded once this side has closed, so it buys
// the peer no time: Close ends slotStallTimeout after its own END at the latest.
func TestSlotConnCloseDoesNotWaitForAPeerThatKeepsSending(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		drive := &fakeDrive{files: make(map[string]string)}
		conn := drive.slotPair(t)
		var peer sync.WaitGroup
		peer.Go(func() {
			for seq := range int64(20) { // Each frame asks for credit well before the watchdog fires.
				drive.send(slotFrame{seq: seq, mode: slotInline, size: 1, data: []byte("a"), requestW1: true})
				time.Sleep(slotStallTimeout / 2)
			}
		})
		start := time.Now()
		conn.Close()
		if took := time.Since(start); took > slotStallTimeout+time.Second {
			t.Errorf("Close took %v while the peer kept sending, want at most %v", took, slotStallTimeout)
		}
		if f, ok := decodeSlot(drive.get("w0")); !ok || f.mode != slotEnd {
			t.Error("Close sent no END")
		}
		peer.Wait()
	})
}

// The watchdog counts from the last progress of this side's own data: a peer
// that takes it slowly, but takes it, still gets all of it and the END.
func TestSlotConnCloseDeliversItsLastDataToASlowPeer(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		drive := &fakeDrive{files: make(map[string]string)}
		conn := drive.slotPair(t)
		for _, b := range []string{"a", "b", "c"} { // The third frame waits for the first slot.
			if _, err := conn.Write([]byte(b)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
		}
		var peer sync.WaitGroup
		peer.Go(func() {
			for seq := range int64(2) {
				time.Sleep(slotStallTimeout * 2 / 3)
				watermark, _ := json.Marshal(slotCredit{Seq: seq}.watermark())
				drive.set("w", string(watermark))
			}
			time.Sleep(slotStallTimeout / 2)
			drive.send(slotFrame{mode: slotEnd})
		})
		start := time.Now()
		if err := conn.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if took := time.Since(start); took < slotStallTimeout {
			t.Errorf("Close took %v, the peer was meant to need more than %v", took, slotStallTimeout)
		}
		if f, ok := decodeSlot(drive.get("w0")); !ok || f.seq != 2 || string(f.data) != "c" {
			t.Errorf("the last frame was not delivered: seq %d, data %q", f.seq, f.data)
		}
		if f, ok := decodeSlot(drive.get("w1")); !ok || f.seq != 3 || f.mode != slotEnd {
			t.Errorf("the END was not delivered: seq %d, mode %d", f.seq, f.mode)
		}
		peer.Wait()
	})
}
