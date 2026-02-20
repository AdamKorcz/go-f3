package gpbft_test

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"testing"

	"github.com/filecoin-project/go-f3/gpbft"
)

// FuzzECChainValidateFromCBOR fuzzes ECChain by deserializing from CBOR
// and then calling Validate() plus other methods to check for panics.
// This focuses on chains that pass CBOR decoding but may violate validation rules.
func FuzzECChainValidateFromCBOR(f *testing.F) {
	ts1 := testTipSet(0, 0x01)
	ts2 := testTipSet(1, 0x02)
	ts3 := testTipSet(5, 0x03)
	ts4 := testTipSet(10, 0x04)

	// Valid multi-tipset chain
	marshalSeed[interface{ MarshalCBOR(io.Writer) error }](f, &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1, &ts2, &ts3, &ts4}})
	// Single tipset
	marshalSeed[interface{ MarshalCBOR(io.Writer) error }](f, &gpbft.ECChain{TipSets: []*gpbft.TipSet{&ts1}})
	// Empty chain
	marshalSeed[interface{ MarshalCBOR(io.Writer) error }](f, &gpbft.ECChain{})

	f.Add([]byte{0x80}) // empty CBOR array
	f.Add([]byte{0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		var chain gpbft.ECChain
		if err := chain.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise validation and accessors - none should panic.
		_ = chain.Validate()
		_ = chain.IsZero()
		_ = chain.Len()
		_ = chain.Base()
		_ = chain.Head()
		_ = chain.Suffix()
		_ = chain.HasSuffix()
		_ = chain.String()
		_ = chain.Key()

		if !chain.IsZero() {
			_ = chain.BaseChain()
			_ = chain.Prefix(0)
			if chain.Len() > 1 {
				_ = chain.Prefix(chain.Len() / 2)
			}
			_ = chain.HasBase(chain.Base())
			_ = chain.Eq(&chain)
			_ = chain.HasPrefix(&chain)
			_ = chain.AllPrefixes()
			_ = chain.KeysForPrefixes()

			// Compare with a different chain
			base := chain.BaseChain()
			_ = chain.HasPrefix(base)
			_ = chain.Eq(base)

			// Exercise Extend with overflow guard
			if chain.Head().Epoch < math.MaxInt64-128 {
				extended := chain.Extend([]byte{0x01})
				_ = extended.Validate()
			}
		}
	})
}

// FuzzTipSetValidate fuzzes TipSet validation with structured inputs.
func FuzzTipSetValidate(f *testing.F) {
	f.Add(int64(0), []byte{0x01}, true)
	f.Add(int64(-1), []byte{}, false)
	f.Add(int64(100), bytes.Repeat([]byte{0x01}, 760), true)
	f.Add(int64(100), bytes.Repeat([]byte{0x01}, 761), true)
	f.Add(int64(9223372036854775807), []byte{0xff}, true) // max int64

	f.Fuzz(func(t *testing.T, epoch int64, key []byte, hasPowerTable bool) {
		ts := &gpbft.TipSet{
			Epoch: epoch,
			Key:   key,
		}
		if hasPowerTable {
			ts.PowerTable = gpbft.MakeCid([]byte("test"))
		}
		// Should not panic.
		_ = ts.Validate()
		_ = ts.String()
		_ = ts.MarshalForSigning()
		_ = ts.Equal(ts)
	})
}

// FuzzECChainJSON fuzzes ECChain JSON serialization/deserialization roundtrip.
func FuzzECChainJSON(f *testing.F) {
	// Valid single tipset
	f.Add([]byte(`[{"Epoch":0,"Key":[{"/":"bafkqaaa"}],"Commitments":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}}]`))
	// Multi-tipset chain
	f.Add([]byte(`[{"Epoch":0,"Key":[{"/":"bafkqaaa"}],"Commitments":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}},{"Epoch":1,"Key":[{"/":"bafkqaab"}],"Commitments":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`null`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var chain gpbft.ECChain
		if err := json.Unmarshal(data, &chain); err != nil {
			return
		}

		// Exercise after JSON decode
		_ = chain.Validate()
		if !chain.IsZero() {
			_ = chain.Key()
			_ = chain.String()
		}

		out, err := json.Marshal(&chain)
		if err != nil {
			return
		}
		var chain2 gpbft.ECChain
		if err := json.Unmarshal(out, &chain2); err != nil {
			t.Fatalf("JSON roundtrip failed: %v", err)
		}
		out2, err := json.Marshal(&chain2)
		if err != nil {
			t.Fatalf("JSON re-marshal failed: %v", err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("JSON roundtrip not idempotent")
		}
	})
}

// FuzzTipSetJSON fuzzes TipSet JSON deserialization.
func FuzzTipSetJSON(f *testing.F) {
	f.Add([]byte(`{"Epoch":0,"Key":[{"/":"bafkqaaa"}],"Commitments":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}}`))
	f.Add([]byte(`{"Epoch":100,"Key":[{"/":"bafkqaaa"},{"/":"bafkqaab"}],"Commitments":"AQIDBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}}`))
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var ts gpbft.TipSet
		if err := json.Unmarshal(data, &ts); err != nil {
			return
		}

		_ = ts.Validate()
		_ = ts.String()

		out, err := json.Marshal(ts)
		if err != nil {
			return
		}
		var ts2 gpbft.TipSet
		if err := json.Unmarshal(out, &ts2); err != nil {
			t.Fatalf("JSON roundtrip failed: %v", err)
		}
		out2, err := json.Marshal(ts2)
		if err != nil {
			t.Fatalf("JSON re-marshal failed: %v", err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("JSON roundtrip not idempotent")
		}
	})
}

// FuzzSupplementalDataJSON fuzzes SupplementalData JSON deserialization.
func FuzzSupplementalDataJSON(f *testing.F) {
	f.Add([]byte(`{"Commitments":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","PowerTable":{"/":"bafkqaaa"}}`))
	f.Add([]byte(`{"Commitments":"AQIDBAUG","PowerTable":{"/":"bafkqaab"}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var sd gpbft.SupplementalData
		if err := json.Unmarshal(data, &sd); err != nil {
			return
		}
		_ = sd.Eq(&sd)

		out, err := json.Marshal(sd)
		if err != nil {
			return
		}
		var sd2 gpbft.SupplementalData
		if err := json.Unmarshal(out, &sd2); err != nil {
			t.Fatalf("JSON roundtrip failed: %v", err)
		}
		out2, err := json.Marshal(sd2)
		if err != nil {
			t.Fatalf("JSON re-marshal failed: %v", err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("JSON roundtrip not idempotent")
		}
	})
}
