package gpbft_test

import (
	"bytes"
	"io"
	"math"
	"testing"

	"github.com/filecoin-project/go-bitfield"
	"github.com/filecoin-project/go-f3/gpbft"
)

// marshalSeed is a helper to create CBOR seeds from Go objects.
func marshalSeed[T interface{ MarshalCBOR(w io.Writer) error }](f *testing.F, v T) {
	f.Helper()
	var buf bytes.Buffer
	if err := v.MarshalCBOR(&buf); err != nil {
		f.Fatalf("failed to marshal seed: %v", err)
	}
	f.Add(buf.Bytes())
}

var testPtCid = gpbft.MakeCid([]byte("powertable"))

func testTipSet(epoch int64, key byte) gpbft.TipSet {
	return gpbft.TipSet{
		Epoch:      epoch,
		Key:        []byte{key},
		PowerTable: testPtCid,
	}
}

// assertCBORIdempotent verifies that re-marshaling a deserialized object produces
// identical bytes, detecting silent data corruption in the roundtrip.
func assertCBORIdempotent[T interface{ MarshalCBOR(w io.Writer) error }](t *testing.T, marshaled []byte, v T) {
	t.Helper()
	var buf bytes.Buffer
	if err := v.MarshalCBOR(&buf); err != nil {
		t.Fatalf("roundtrip re-marshal failed: %v", err)
	}
	if !bytes.Equal(marshaled, buf.Bytes()) {
		t.Fatalf("roundtrip not idempotent: marshal(unmarshal(marshal(x))) != marshal(x)")
	}
}

// FuzzGMessageUnmarshalCBOR fuzzes the CBOR deserialization of GMessage,
// the primary message type received from the network via pubsub.
func FuzzGMessageUnmarshalCBOR(f *testing.F) {
	// Seed 1: minimal GMessage with nil justification, empty chain
	marshalSeed(f, &gpbft.GMessage{
		Sender: 0,
		Vote: gpbft.Payload{
			Instance: 0, Round: 0, Phase: gpbft.QUALITY_PHASE,
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signature: []byte{0x01},
	})

	// Seed 2: GMessage with a non-empty chain (exercises ECChain unmarshal)
	ts := testTipSet(1, 0x01)
	marshalSeed(f, &gpbft.GMessage{
		Sender: 42,
		Vote: gpbft.Payload{
			Instance: 10,
			Round:    0,
			Phase:    gpbft.QUALITY_PHASE,
			Value:    &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts}},
			SupplementalData: gpbft.SupplementalData{
				PowerTable: testPtCid,
			},
		},
		Signature: bytes.Repeat([]byte{0xab}, 96),
		Ticket:    bytes.Repeat([]byte{0xcd}, 96),
	})

	// Seed 3: GMessage with Justification (exercises deep nesting)
	ts2 := testTipSet(2, 0x02)
	marshalSeed(f, &gpbft.GMessage{
		Sender: 1,
		Vote: gpbft.Payload{
			Instance: 5, Round: 1, Phase: gpbft.COMMIT_PHASE,
			Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts, &ts2}},
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signature: []byte{0x01, 0x02},
		Justification: &gpbft.Justification{
			Vote: gpbft.Payload{
				Instance: 5, Round: 1, Phase: gpbft.PREPARE_PHASE,
				Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts, &ts2}},
				SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
			},
			Signers:   bitfield.NewFromSet([]uint64{0, 1, 5, 100}),
			Signature: bytes.Repeat([]byte{0xef}, 96),
		},
	})

	// Seed 4: GMessage for CONVERGE phase (has ticket)
	marshalSeed(f, &gpbft.GMessage{
		Sender: 99,
		Vote: gpbft.Payload{
			Instance: 7, Round: 3, Phase: gpbft.CONVERGE_PHASE,
			Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts}},
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signature: bytes.Repeat([]byte{0x11}, 48),
		Ticket:    bytes.Repeat([]byte{0x22}, 48),
		Justification: &gpbft.Justification{
			Vote: gpbft.Payload{
				Instance: 7, Round: 2, Phase: gpbft.COMMIT_PHASE,
				SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
			},
			Signers:   bitfield.NewFromSet([]uint64{0}),
			Signature: bytes.Repeat([]byte{0x33}, 96),
		},
	})

	// Adversarial patterns
	f.Add([]byte{0xff})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0x9f}, 100))

	f.Fuzz(func(t *testing.T, data []byte) {
		var msg gpbft.GMessage
		if err := msg.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise methods on the deserialized message - check for panics.
		_ = msg.String()
		_ = msg.Vote.MarshalForSigning("fuzz-net")
		if msg.Vote.Value != nil {
			_ = msg.Vote.Value.Validate()
			_ = msg.Vote.Value.Key()
			_ = msg.Vote.Value.String()
			_ = msg.Vote.Value.IsZero()
			if !msg.Vote.Value.IsZero() {
				_ = msg.Vote.Value.Base()
				_ = msg.Vote.Value.Head()
				_ = msg.Vote.Value.Suffix()
			}
		}
		if msg.Justification != nil {
			if msg.Justification.Vote.Value != nil {
				_ = msg.Justification.Vote.Value.Validate()
				_ = msg.Justification.Vote.Value.Key()
			}
			// Exercise bitfield iteration
			_ = msg.Justification.Signers.ForEach(func(i uint64) error { return nil })
		}

		// Roundtrip check
		var buf bytes.Buffer
		if err := msg.MarshalCBOR(&buf); err != nil {
			return
		}
		var msg2 gpbft.GMessage
		if err := msg2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: marshal succeeded but unmarshal of result failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &msg2)
	})
}

// FuzzPartialGMessageUnmarshalCBOR fuzzes PartialGMessage CBOR deserialization.
func FuzzPartialGMessageUnmarshalCBOR(f *testing.F) {
	ts := testTipSet(1, 0x01)
	chain := &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts}}

	// Seed 1: PartialGMessage with real chain key
	gmsg := &gpbft.GMessage{
		Sender: 1,
		Vote: gpbft.Payload{
			Instance: 1, Round: 0, Phase: gpbft.QUALITY_PHASE,
			Value:            chain,
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signature: []byte{0x01},
	}
	marshalSeed(f, &gpbft.PartialGMessage{
		GMessage:     gmsg,
		VoteValueKey: chain.Key(),
	})

	// Seed 2: with justification
	ts2 := testTipSet(2, 0x02)
	chain2 := &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts, &ts2}}
	gmsg2 := &gpbft.GMessage{
		Sender: 5,
		Vote: gpbft.Payload{
			Instance: 3, Round: 1, Phase: gpbft.PREPARE_PHASE,
			Value:            chain2,
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signature: bytes.Repeat([]byte{0xaa}, 48),
		Justification: &gpbft.Justification{
			Vote: gpbft.Payload{
				Instance: 3, Round: 0, Phase: gpbft.COMMIT_PHASE,
				SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
			},
			Signers:   bitfield.NewFromSet([]uint64{0, 1}),
			Signature: bytes.Repeat([]byte{0xbb}, 96),
		},
	}
	marshalSeed(f, &gpbft.PartialGMessage{
		GMessage:     gmsg2,
		VoteValueKey: chain2.Key(),
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var msg gpbft.PartialGMessage
		if err := msg.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise deserialized fields
		if msg.GMessage != nil {
			_ = msg.GMessage.String()
			_ = msg.Vote.MarshalForSigningWithValueKey("fuzz-net", msg.VoteValueKey)
			if msg.Vote.Value != nil {
				_ = msg.Vote.Value.Validate()
				_ = msg.Vote.Value.Key()
			}
			if msg.Justification != nil {
				_ = msg.Justification.Signers.ForEach(func(i uint64) error { return nil })
			}
		}

		var buf bytes.Buffer
		if err := msg.MarshalCBOR(&buf); err != nil {
			return
		}
		var msg2 gpbft.PartialGMessage
		if err := msg2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &msg2)
	})
}

// FuzzPayloadUnmarshalCBOR fuzzes Payload CBOR deserialization.
func FuzzPayloadUnmarshalCBOR(f *testing.F) {
	ts := testTipSet(0, 0x01)

	// Seed 1: payload with chain
	marshalSeed(f, &gpbft.Payload{
		Instance: 0, Round: 0, Phase: gpbft.QUALITY_PHASE,
		Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts}},
		SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
	})

	// Seed 2: payload with nil value (bottom vote)
	marshalSeed(f, &gpbft.Payload{
		Instance: 1, Round: 1, Phase: gpbft.COMMIT_PHASE,
		SupplementalData: gpbft.SupplementalData{
			PowerTable:  testPtCid,
			Commitments: [32]byte{1, 2, 3},
		},
	})

	// Seed 3: payload with multi-tipset chain
	ts2 := testTipSet(1, 0x02)
	ts3 := testTipSet(2, 0x03)
	marshalSeed(f, &gpbft.Payload{
		Instance: 100, Round: 50, Phase: gpbft.DECIDE_PHASE,
		Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts, &ts2, &ts3}},
		SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var p gpbft.Payload
		if err := p.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise methods
		_ = p.MarshalForSigning("fuzz-net")
		_ = p.Eq(&p)
		if p.Value != nil {
			_ = p.Value.Validate()
			_ = p.Value.Key()
			_ = p.MarshalForSigningWithValueKey("fuzz-net", p.Value.Key())
		}

		var buf bytes.Buffer
		if err := p.MarshalCBOR(&buf); err != nil {
			return
		}
		var p2 gpbft.Payload
		if err := p2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &p2)
		if !p.Eq(&p2) {
			t.Fatalf("roundtrip produced non-equal payload")
		}
	})
}

// FuzzJustificationUnmarshalCBOR fuzzes Justification CBOR deserialization.
func FuzzJustificationUnmarshalCBOR(f *testing.F) {
	ts := testTipSet(0, 0x01)

	// Seed 1: justification with chain and bitfield with scattered bits
	marshalSeed(f, &gpbft.Justification{
		Vote: gpbft.Payload{
			Instance: 5, Round: 1, Phase: gpbft.PREPARE_PHASE,
			Value:            &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts}},
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signers:   bitfield.NewFromSet([]uint64{0, 1, 5, 10, 50, 100, 500}),
		Signature: bytes.Repeat([]byte{0xab}, 96),
	})

	// Seed 2: justification for COMMIT (bottom vote)
	marshalSeed(f, &gpbft.Justification{
		Vote: gpbft.Payload{
			Instance: 5, Round: 2, Phase: gpbft.COMMIT_PHASE,
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signers:   bitfield.NewFromSet([]uint64{0, 1, 2, 3, 4}),
		Signature: bytes.Repeat([]byte{0xcd}, 48),
	})

	// Seed 3: large bitfield
	largeBits := make([]uint64, 1000)
	for i := range largeBits {
		largeBits[i] = uint64(i * 3)
	}
	marshalSeed(f, &gpbft.Justification{
		Vote: gpbft.Payload{
			Instance: 1, Round: 0, Phase: gpbft.QUALITY_PHASE,
			SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		},
		Signers:   bitfield.NewFromSet(largeBits),
		Signature: []byte{0x01},
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var j gpbft.Justification
		if err := j.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise bitfield operations (common source of bugs)
		var count int
		_ = j.Signers.ForEach(func(i uint64) error {
			count++
			return nil
		})
		_, _ = j.Signers.Count()
		_ = j.Vote.MarshalForSigning("fuzz-net")
		if j.Vote.Value != nil {
			_ = j.Vote.Value.Validate()
			_ = j.Vote.Value.Key()
		}

		var buf bytes.Buffer
		if err := j.MarshalCBOR(&buf); err != nil {
			return
		}
		var j2 gpbft.Justification
		if err := j2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &j2)
	})
}

// FuzzTipSetUnmarshalCBOR fuzzes TipSet CBOR deserialization.
func FuzzTipSetUnmarshalCBOR(f *testing.F) {
	// Seed 1: minimal valid tipset
	marshalSeed(f, &gpbft.TipSet{
		Epoch: 0, Key: []byte{0x01}, PowerTable: testPtCid,
	})

	// Seed 2: tipset with max-length key
	marshalSeed(f, &gpbft.TipSet{
		Epoch: 1000000, Key: bytes.Repeat([]byte{0xab}, 760), PowerTable: testPtCid,
		Commitments: [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	})

	// Seed 3: negative epoch
	marshalSeed(f, &gpbft.TipSet{
		Epoch: -1, Key: []byte{0xff, 0xfe}, PowerTable: testPtCid,
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var ts gpbft.TipSet
		if err := ts.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise post-unmarshal methods
		_ = ts.Validate()
		_ = ts.String()
		_ = ts.MarshalForSigning()
		_ = ts.Equal(&ts)

		var buf bytes.Buffer
		if err := ts.MarshalCBOR(&buf); err != nil {
			return
		}
		var ts2 gpbft.TipSet
		if err := ts2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &ts2)
	})
}

// FuzzECChainUnmarshalCBOR fuzzes ECChain CBOR deserialization.
func FuzzECChainUnmarshalCBOR(f *testing.F) {
	ts1 := testTipSet(0, 0x01)
	ts2 := testTipSet(1, 0x02)
	ts3 := testTipSet(5, 0x03)

	// Seed 1: single tipset chain
	marshalSeed(f, &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1}})

	// Seed 2: multi-tipset chain
	marshalSeed(f, &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1, &ts2, &ts3}})

	// Seed 3: empty chain
	marshalSeed(f, &gpbft.ECChain{})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var chain gpbft.ECChain
		if err := chain.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		_ = chain.Validate()
		_ = chain.Key()
		_ = chain.String()
		_ = chain.IsZero()
		if !chain.IsZero() {
			_ = chain.Base()
			_ = chain.Head()
			_ = chain.Suffix()
			_ = chain.BaseChain()
			_ = chain.HasSuffix()
			_ = chain.Prefix(0)
			_ = chain.AllPrefixes()
			_ = chain.KeysForPrefixes()
			_ = chain.HasBase(chain.Base())
			_ = chain.Eq(&chain)

			// Exercise Extend - guard against int64 epoch overflow
			if chain.Head().Epoch < math.MaxInt64-128 {
				extended := chain.Extend([]byte{0x01})
				_ = extended.Validate()
				_ = extended.Key()
			}

			// Test HasPrefix with a different chain
			base := chain.BaseChain()
			_ = chain.HasPrefix(base)
		}

		var buf bytes.Buffer
		if err := chain.MarshalCBOR(&buf); err != nil {
			return
		}
		var chain2 gpbft.ECChain
		if err := chain2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &chain2)
	})
}

// FuzzSupplementalDataUnmarshalCBOR fuzzes SupplementalData CBOR deserialization.
func FuzzSupplementalDataUnmarshalCBOR(f *testing.F) {
	marshalSeed(f, &gpbft.SupplementalData{
		PowerTable: testPtCid,
	})
	marshalSeed(f, &gpbft.SupplementalData{
		Commitments: [32]byte{0xff, 0xfe, 0xfd},
		PowerTable:  gpbft.MakeCid([]byte("other")),
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var sd gpbft.SupplementalData
		if err := sd.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}
		_ = sd.Eq(&sd)

		var buf bytes.Buffer
		if err := sd.MarshalCBOR(&buf); err != nil {
			return
		}
		var sd2 gpbft.SupplementalData
		if err := sd2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &sd2)
		if !sd.Eq(&sd2) {
			t.Fatalf("roundtrip produced non-equal SupplementalData")
		}
	})
}

// FuzzPowerEntryUnmarshalCBOR fuzzes PowerEntry CBOR deserialization.
func FuzzPowerEntryUnmarshalCBOR(f *testing.F) {
	marshalSeed(f, &gpbft.PowerEntry{
		ID: 1, Power: gpbft.NewStoragePower(1000),
		PubKey: bytes.Repeat([]byte{0x01}, 48),
	})
	marshalSeed(f, &gpbft.PowerEntry{
		ID: 999, Power: gpbft.NewStoragePower(1),
		PubKey: []byte{0x02},
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var pe gpbft.PowerEntry
		if err := pe.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		_ = pe.Equal(&pe)
		_ = pe.Power.Sign()

		var buf bytes.Buffer
		if err := pe.MarshalCBOR(&buf); err != nil {
			return
		}
		var pe2 gpbft.PowerEntry
		if err := pe2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &pe2)
		if !pe.Equal(&pe2) {
			t.Fatalf("roundtrip produced non-equal PowerEntry")
		}
	})
}

// FuzzPayloadMarshalForSigning fuzzes the MarshalForSigning method with
// arbitrary payloads and network names to check for panics.
func FuzzPayloadMarshalForSigning(f *testing.F) {
	f.Add(uint64(0), uint64(0), uint8(0), "testnet")
	f.Add(uint64(1), uint64(100), uint8(3), "mainnet")
	f.Add(uint64(18446744073709551615), uint64(18446744073709551615), uint8(6), "")

	f.Fuzz(func(t *testing.T, instance uint64, round uint64, phase uint8, network string) {
		p := gpbft.Payload{
			Instance: instance,
			Round:    round,
			Phase:    gpbft.Phase(phase),
		}
		_ = p.MarshalForSigning(gpbft.NetworkName(network))
	})
}

// FuzzPowerEntriesUnmarshalCBOR fuzzes PowerEntries (slice of PowerEntry) CBOR
// deserialization, which is used in ResponseHeader for power table transfer.
func FuzzPowerEntriesUnmarshalCBOR(f *testing.F) {
	entries := gpbft.PowerEntries{
		{ID: 1, Power: gpbft.NewStoragePower(100), PubKey: bytes.Repeat([]byte{0x01}, 48)},
		{ID: 2, Power: gpbft.NewStoragePower(200), PubKey: bytes.Repeat([]byte{0x02}, 48)},
		{ID: 3, Power: gpbft.NewStoragePower(50), PubKey: bytes.Repeat([]byte{0x03}, 48)},
	}
	var buf bytes.Buffer
	if err := entries.MarshalCBOR(&buf); err != nil {
		f.Fatal(err)
	}
	f.Add(buf.Bytes())
	f.Add([]byte{0x80}) // empty array
	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var pe gpbft.PowerEntries
		if err := pe.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise power table operations
		if len(pe) > 0 {
			_ = pe.PublicKeys()
			_ = pe.Len()
			_ = pe.Equal(pe)
			_, _, _ = pe.Scaled()
		}

		var buf bytes.Buffer
		if err := pe.MarshalCBOR(&buf); err != nil {
			return
		}
		var pe2 gpbft.PowerEntries
		if err := pe2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &pe2)
		if !pe.Equal(pe2) {
			t.Fatalf("roundtrip produced non-equal PowerEntries")
		}
	})
}

// FuzzGetSigners fuzzes Justification.GetSigners with arbitrary bitfields
// against a constructed power table. This tests the boundary between untrusted
// bitfield data and the power table lookup.
func FuzzGetSigners(f *testing.F) {
	// All valid signer indices
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(0), uint64(1), uint64(0))
	// Out-of-range signer indices
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(5), uint64(100), uint64(1000))
	// Mixed valid/invalid
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(0), uint64(999), uint64(1))
	// Edge case: max uint64 signer index
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(math.MaxUint64), uint64(0), uint64(1))

	f.Fuzz(func(t *testing.T, id1 uint64, power1 int64, id2 uint64, power2 int64, bit1 uint64, bit2 uint64, bit3 uint64) {
		if power1 <= 0 || power2 <= 0 || id1 == id2 {
			return
		}

		pt := gpbft.NewPowerTable()
		if err := pt.Add(
			gpbft.PowerEntry{ID: gpbft.ActorID(id1), Power: gpbft.NewStoragePower(power1), PubKey: bytes.Repeat([]byte{0x01}, 48)},
			gpbft.PowerEntry{ID: gpbft.ActorID(id2), Power: gpbft.NewStoragePower(power2), PubKey: bytes.Repeat([]byte{0x02}, 48)},
		); err != nil {
			return
		}

		// Create justification with fuzzed signer bitfield
		j := &gpbft.Justification{
			Signers: bitfield.NewFromSet([]uint64{bit1, bit2, bit3}),
		}
		power, signers, err := j.GetSigners(pt)
		if err != nil {
			return // Expected for out-of-range indices
		}

		// Validate: returned signers must be in bounds with positive power
		for _, idx := range signers {
			if idx < 0 || idx >= pt.Len() {
				t.Fatalf("signer index %d out of bounds [0, %d)", idx, pt.Len())
			}
		}
		if len(signers) > 0 && power <= 0 {
			t.Fatalf("got %d signers but non-positive power: %d", len(signers), power)
		}

		// Test with nil justification
		var nilJ *gpbft.Justification
		nilPower, nilSigners, nilErr := nilJ.GetSigners(pt)
		if nilErr != nil || nilPower != 0 || nilSigners != nil {
			t.Fatalf("nil justification should return zero values")
		}
	})
}

// FuzzPowerTableAddValidate fuzzes PowerTable construction via Add() and verifies
// that Validate() passes on correctly constructed tables.
func FuzzPowerTableAddValidate(f *testing.F) {
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(3), int64(50), false)
	f.Add(uint64(1), int64(1), uint64(1), int64(2), uint64(3), int64(100), true) // duplicate ID
	f.Add(uint64(0), int64(0), uint64(1), int64(-1), uint64(2), int64(1), false) // zero/negative power

	f.Fuzz(func(t *testing.T, id1 uint64, power1 int64, id2 uint64, power2 int64, id3 uint64, power3 int64, addOneByOne bool) {
		entries := []gpbft.PowerEntry{
			{ID: gpbft.ActorID(id1), Power: gpbft.NewStoragePower(power1), PubKey: bytes.Repeat([]byte{0x01}, 48)},
			{ID: gpbft.ActorID(id2), Power: gpbft.NewStoragePower(power2), PubKey: bytes.Repeat([]byte{0x02}, 48)},
			{ID: gpbft.ActorID(id3), Power: gpbft.NewStoragePower(power3), PubKey: bytes.Repeat([]byte{0x03}, 48)},
		}

		pt := gpbft.NewPowerTable()
		if addOneByOne {
			// Each individual Add is atomic: it either fully succeeds or returns
			// an error without modifying the table.
			for _, e := range entries {
				_ = pt.Add(e)
			}
		} else {
			// NOTE: A batch Add that fails partway through leaves the table
			// inconsistent (some entries added, but not sorted/rescaled).
			// This is a known property; callers must check the error.
			if err := pt.Add(entries...); err != nil {
				return
			}
		}

		if pt.Len() == 0 {
			return
		}

		// Validate must pass for a table constructed via successful Add calls
		if err := pt.Validate(); err != nil {
			t.Fatalf("PowerTable.Validate() failed after Add(): %v", err)
		}

		// Exercise operations on the valid table
		for _, e := range pt.Entries {
			power, key := pt.Get(e.ID)
			if power <= 0 {
				t.Fatalf("entry %d has non-positive scaled power: %d", e.ID, power)
			}
			if key == nil {
				t.Fatalf("entry %d has nil key", e.ID)
			}
		}

		// Copy and validate the copy
		cp := pt.Copy()
		if err := cp.Validate(); err != nil {
			t.Fatalf("PowerTable.Validate() failed on copy: %v", err)
		}
	})
}
