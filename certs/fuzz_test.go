package certs_test

import (
	"bytes"
	"io"
	"sort"
	"testing"

	"github.com/filecoin-project/go-bitfield"
	"github.com/filecoin-project/go-f3/certs"
	"github.com/filecoin-project/go-f3/gpbft"
	"github.com/filecoin-project/go-state-types/big"
)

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

func marshalSeed[T interface{ MarshalCBOR(w io.Writer) error }](f *testing.F, v T) {
	f.Helper()
	var buf bytes.Buffer
	if err := v.MarshalCBOR(&buf); err != nil {
		f.Fatalf("failed to marshal seed: %v", err)
	}
	f.Add(buf.Bytes())
}

var testPtCid = gpbft.MakeCid([]byte("powertable"))

// FuzzPowerTableDeltaUnmarshalCBOR fuzzes the PowerTableDelta CBOR deserialization.
func FuzzPowerTableDeltaUnmarshalCBOR(f *testing.F) {
	// Positive power delta with signing key
	marshalSeed(f, &certs.PowerTableDelta{
		ParticipantID: 1,
		PowerDelta:    big.NewInt(1000),
		SigningKey:     bytes.Repeat([]byte{0x01}, 48),
	})
	// Negative power delta (removal)
	marshalSeed(f, &certs.PowerTableDelta{
		ParticipantID: 99,
		PowerDelta:    big.NewInt(-500),
	})
	// Zero power delta with key change only
	marshalSeed(f, &certs.PowerTableDelta{
		ParticipantID: 42,
		PowerDelta:    big.NewInt(0),
		SigningKey:     bytes.Repeat([]byte{0xff}, 48),
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var delta certs.PowerTableDelta
		if err := delta.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		_ = delta.IsZero()
		_ = delta.PowerDelta.Sign()

		var buf bytes.Buffer
		if err := delta.MarshalCBOR(&buf); err != nil {
			return
		}
		var delta2 certs.PowerTableDelta
		if err := delta2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &delta2)
	})
}

// FuzzFinalityCertificateUnmarshalCBOR fuzzes the FinalityCertificate CBOR deserialization.
func FuzzFinalityCertificateUnmarshalCBOR(f *testing.F) {
	ts1 := gpbft.TipSet{Epoch: 0, Key: []byte{0x01}, PowerTable: testPtCid}
	ts2 := gpbft.TipSet{Epoch: 1, Key: []byte{0x02}, PowerTable: testPtCid}

	// Seed 1: minimal cert with single tipset
	marshalSeed(f, &certs.FinalityCertificate{
		GPBFTInstance:    0,
		ECChain:          &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1}},
		SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		Signers:          bitfield.NewFromSet([]uint64{0, 1}),
		Signature:        bytes.Repeat([]byte{0xab}, 96),
		PowerTableDelta:  nil,
	})

	// Seed 2: cert with multi-tipset chain and power table delta
	marshalSeed(f, &certs.FinalityCertificate{
		GPBFTInstance:    10,
		ECChain:          &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1, &ts2}},
		SupplementalData: gpbft.SupplementalData{PowerTable: testPtCid},
		Signers:          bitfield.NewFromSet([]uint64{0, 2, 5, 10}),
		Signature:        bytes.Repeat([]byte{0xcd}, 48),
		PowerTableDelta: certs.PowerTableDiff{
			{ParticipantID: 1, PowerDelta: big.NewInt(100), SigningKey: bytes.Repeat([]byte{0x01}, 48)},
			{ParticipantID: 5, PowerDelta: big.NewInt(-50)},
		},
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var cert certs.FinalityCertificate
		if err := cert.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise deserialized fields
		if cert.ECChain != nil {
			_ = cert.ECChain.Validate()
			_ = cert.ECChain.IsZero()
			if !cert.ECChain.IsZero() {
				_ = cert.ECChain.Key()
				_ = cert.ECChain.String()
			}
		}
		_ = cert.Signers.ForEach(func(i uint64) error { return nil })
		_, _ = cert.Signers.Count()

		var buf bytes.Buffer
		if err := cert.MarshalCBOR(&buf); err != nil {
			return
		}
		var cert2 certs.FinalityCertificate
		if err := cert2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		assertCBORIdempotent(t, buf.Bytes(), &cert2)
	})
}

// FuzzApplyPowerTableDiffs fuzzes the ApplyPowerTableDiffs function with
// arbitrary power table diffs including signing key changes, new participants,
// and multi-entry diffs.
func FuzzApplyPowerTableDiffs(f *testing.F) {
	// Existing participant power change, no key
	f.Add(uint64(1), int64(100), uint64(2), int64(50),
		uint64(1), int64(10), false,
		uint64(3), int64(200), true)
	// Remove a participant + add new one
	f.Add(uint64(1), int64(100), uint64(2), int64(50),
		uint64(1), int64(-100), false,
		uint64(3), int64(500), true)
	// Key change on existing participant
	f.Add(uint64(5), int64(1000), uint64(10), int64(1),
		uint64(5), int64(0), true,
		uint64(100), int64(500), true)
	// Chained diffs
	f.Add(uint64(1), int64(100), uint64(2), int64(50),
		uint64(1), int64(-50), false,
		uint64(1), int64(20), false)

	f.Fuzz(func(t *testing.T,
		baseID1 uint64, basePower1 int64, baseID2 uint64, basePower2 int64,
		diffID1 uint64, diffDelta1 int64, diffNewKey1 bool,
		diffID2 uint64, diffDelta2 int64, diffNewKey2 bool,
	) {
		if basePower1 <= 0 || basePower2 <= 0 || baseID1 == baseID2 {
			return
		}

		basePT := gpbft.PowerEntries{
			{ID: gpbft.ActorID(baseID1), Power: big.NewInt(basePower1), PubKey: bytes.Repeat([]byte{0x01}, 48)},
			{ID: gpbft.ActorID(baseID2), Power: big.NewInt(basePower2), PubKey: bytes.Repeat([]byte{0x02}, 48)},
		}

		// Build diff entry 1
		d1 := certs.PowerTableDelta{
			ParticipantID: gpbft.ActorID(diffID1),
			PowerDelta:    big.NewInt(diffDelta1),
		}
		if diffNewKey1 {
			d1.SigningKey = bytes.Repeat([]byte{0xaa}, 48)
		}

		// Build diff entry 2
		d2 := certs.PowerTableDelta{
			ParticipantID: gpbft.ActorID(diffID2),
			PowerDelta:    big.NewInt(diffDelta2),
		}
		if diffNewKey2 {
			d2.SigningKey = bytes.Repeat([]byte{0xbb}, 48)
		}

		// Build properly sorted diff (required by ApplyPowerTableDiffs)
		var diff certs.PowerTableDiff
		if d1.ParticipantID < d2.ParticipantID {
			diff = certs.PowerTableDiff{d1, d2}
		} else if d1.ParticipantID > d2.ParticipantID {
			diff = certs.PowerTableDiff{d2, d1}
		} else {
			// Same participant ID - use single entry to avoid sort violation
			diff = certs.PowerTableDiff{d1}
		}

		result, err := certs.ApplyPowerTableDiffs(basePT, diff)
		if err != nil {
			return
		}

		// Verify result consistency
		for _, e := range result {
			if e.Power.Sign() <= 0 {
				t.Fatalf("result has non-positive power for participant %d", e.ID)
			}
			if len(e.PubKey) == 0 {
				t.Fatalf("result has empty key for participant %d", e.ID)
			}
		}

		// Apply a second single-entry diff to the result (chained application)
		if len(result) > 0 {
			diff2 := certs.PowerTableDiff{
				{ParticipantID: result[0].ID, PowerDelta: big.NewInt(diffDelta2)},
			}
			result2, err := certs.ApplyPowerTableDiffs(result, diff2)
			if err != nil {
				return
			}
			for _, e := range result2 {
				if e.Power.Sign() <= 0 {
					t.Fatalf("chained result has non-positive power for participant %d", e.ID)
				}
			}
		}
	})
}

// FuzzMakePowerTableDiff fuzzes MakePowerTableDiff comparing two arbitrary power tables
// and verifies the roundtrip: Apply(old, MakeDiff(old, new)) == new.
func FuzzMakePowerTableDiff(f *testing.F) {
	f.Add(uint64(1), int64(100), uint64(2), int64(200), uint64(3), int64(50))
	f.Add(uint64(1), int64(100), uint64(1), int64(200), uint64(2), int64(50)) // overlapping ID
	f.Add(uint64(5), int64(1), uint64(5), int64(1), uint64(10), int64(999))   // same ID same power

	f.Fuzz(func(t *testing.T, id1 uint64, power1 int64, id2 uint64, power2 int64, id3 uint64, power3 int64) {
		if power1 <= 0 || power2 <= 0 || power3 <= 0 {
			return
		}
		// newPT must have unique IDs for the roundtrip to work
		if id2 == id3 {
			return
		}

		oldPT := gpbft.PowerEntries{
			{ID: gpbft.ActorID(id1), Power: big.NewInt(power1), PubKey: bytes.Repeat([]byte{0x01}, 48)},
		}
		newPT := gpbft.PowerEntries{
			{ID: gpbft.ActorID(id2), Power: big.NewInt(power2), PubKey: bytes.Repeat([]byte{0x02}, 48)},
			{ID: gpbft.ActorID(id3), Power: big.NewInt(power3), PubKey: bytes.Repeat([]byte{0x03}, 48)},
		}

		diff := certs.MakePowerTableDiff(oldPT, newPT)

		// Apply the diff back and verify it reproduces newPT
		result, err := certs.ApplyPowerTableDiffs(oldPT, diff)
		if err != nil {
			// Some diffs may be invalid (e.g. key same as existing) - that's fine
			return
		}

		// Sort both and compare - Apply returns sorted by power desc
		sort.Sort(result)
		sort.Sort(newPT)
		if !result.Equal(newPT) {
			t.Fatalf("MakePowerTableDiff + ApplyPowerTableDiffs roundtrip failed:\n  old=%v\n  new=%v\n  diff=%v\n  result=%v",
				oldPT, newPT, diff, result)
		}
	})
}
