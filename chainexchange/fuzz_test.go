package chainexchange_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/filecoin-project/go-f3/chainexchange"
	"github.com/filecoin-project/go-f3/gpbft"
)

func marshalSeed[T interface{ MarshalCBOR(w io.Writer) error }](f *testing.F, v T) {
	f.Helper()
	var buf bytes.Buffer
	if err := v.MarshalCBOR(&buf); err != nil {
		f.Fatalf("failed to marshal seed: %v", err)
	}
	f.Add(buf.Bytes())
}

var testPtCid = gpbft.MakeCid([]byte("powertable"))

// FuzzChainExchangeMessageUnmarshalCBOR fuzzes the chainexchange Message CBOR deserialization.
// These messages are received from the pubsub network and contain EC chains.
func FuzzChainExchangeMessageUnmarshalCBOR(f *testing.F) {
	ts1 := gpbft.TipSet{Epoch: 0, Key: []byte{0x01}, PowerTable: testPtCid}
	ts2 := gpbft.TipSet{Epoch: 1, Key: []byte{0x02}, PowerTable: testPtCid}
	ts3 := gpbft.TipSet{Epoch: 5, Key: []byte{0x03}, PowerTable: testPtCid}

	// Seed 1: single tipset chain
	marshalSeed(f, &chainexchange.Message{
		Instance:  0,
		Chain:     &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1}},
		Timestamp: 1000,
	})

	// Seed 2: multi-tipset chain
	marshalSeed(f, &chainexchange.Message{
		Instance:  100,
		Chain:     &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1, &ts2, &ts3}},
		Timestamp: 1706000000,
	})

	// Seed 3: negative timestamp
	marshalSeed(f, &chainexchange.Message{
		Instance:  1,
		Chain:     &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1}},
		Timestamp: -1,
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var msg chainexchange.Message
		if err := msg.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise chain operations after deserialization
		if msg.Chain != nil {
			_ = msg.Chain.Validate()
			_ = msg.Chain.IsZero()
			if !msg.Chain.IsZero() {
				_ = msg.Chain.Key()
				_ = msg.Chain.String()
				_ = msg.Chain.Base()
				_ = msg.Chain.Head()
			}
		}

		var buf bytes.Buffer
		if err := msg.MarshalCBOR(&buf); err != nil {
			return
		}
		var msg2 chainexchange.Message
		if err := msg2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		var buf2 bytes.Buffer
		if err := msg2.MarshalCBOR(&buf2); err != nil {
			t.Fatalf("roundtrip re-marshal failed: %v", err)
		}
		if !bytes.Equal(buf.Bytes(), buf2.Bytes()) {
			t.Fatalf("roundtrip not idempotent")
		}
	})
}
