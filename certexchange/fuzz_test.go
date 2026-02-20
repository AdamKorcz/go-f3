package certexchange_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/filecoin-project/go-f3/certexchange"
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

// FuzzRequestUnmarshalCBOR fuzzes the certexchange Request CBOR deserialization.
// This is directly exposed to network peers via the certexchange protocol stream.
func FuzzRequestUnmarshalCBOR(f *testing.F) {
	marshalSeed(f, &certexchange.Request{
		FirstInstance: 0, Limit: 256, IncludePowerTable: true,
	})
	marshalSeed(f, &certexchange.Request{
		FirstInstance: ^uint64(0), Limit: ^uint64(0), IncludePowerTable: false,
	})
	marshalSeed(f, &certexchange.Request{
		FirstInstance: 1000, Limit: 1, IncludePowerTable: true,
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var req certexchange.Request
		if err := req.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}
		var buf bytes.Buffer
		if err := req.MarshalCBOR(&buf); err != nil {
			return
		}
		var req2 certexchange.Request
		if err := req2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		var buf2 bytes.Buffer
		if err := req2.MarshalCBOR(&buf2); err != nil {
			t.Fatalf("roundtrip re-marshal failed: %v", err)
		}
		if !bytes.Equal(buf.Bytes(), buf2.Bytes()) {
			t.Fatalf("roundtrip not idempotent")
		}
	})
}

// FuzzResponseHeaderUnmarshalCBOR fuzzes the certexchange ResponseHeader CBOR deserialization.
func FuzzResponseHeaderUnmarshalCBOR(f *testing.F) {
	// Seed with empty power table
	marshalSeed(f, &certexchange.ResponseHeader{
		PendingInstance: 0, PowerTable: nil,
	})
	// Seed with populated power table
	marshalSeed(f, &certexchange.ResponseHeader{
		PendingInstance: 100,
		PowerTable: gpbft.PowerEntries{
			{ID: 1, Power: gpbft.NewStoragePower(1000), PubKey: bytes.Repeat([]byte{0x01}, 48)},
			{ID: 2, Power: gpbft.NewStoragePower(500), PubKey: bytes.Repeat([]byte{0x02}, 48)},
			{ID: 3, Power: gpbft.NewStoragePower(200), PubKey: bytes.Repeat([]byte{0x03}, 48)},
		},
	})

	f.Add([]byte{0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var resp certexchange.ResponseHeader
		if err := resp.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
			return
		}

		// Exercise deserialized power table
		if len(resp.PowerTable) > 0 {
			_ = resp.PowerTable.PublicKeys()
			_, _, _ = resp.PowerTable.Scaled()
		}

		var buf bytes.Buffer
		if err := resp.MarshalCBOR(&buf); err != nil {
			return
		}
		var resp2 certexchange.ResponseHeader
		if err := resp2.UnmarshalCBOR(bytes.NewReader(buf.Bytes())); err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
		var buf2 bytes.Buffer
		if err := resp2.MarshalCBOR(&buf2); err != nil {
			t.Fatalf("roundtrip re-marshal failed: %v", err)
		}
		if !bytes.Equal(buf.Bytes(), buf2.Bytes()) {
			t.Fatalf("roundtrip not idempotent")
		}
	})
}
