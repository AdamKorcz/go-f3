package merkle_test

import (
	"testing"

	"github.com/filecoin-project/go-f3/merkle"
)

// FuzzMerkleTree fuzzes the merkle tree construction to check for panics
// and verify that proofs are consistent with the tree root.
func FuzzMerkleTree(f *testing.F) {
	f.Add([]byte("hello"), uint8(1))
	f.Add([]byte("a\x00b\x00c"), uint8(3))
	f.Add([]byte{}, uint8(0))
	f.Add([]byte("x"), uint8(1))
	f.Add([]byte("\x00\x00\x00"), uint8(3)) // empty-ish chunks
	f.Add([]byte("abcdefghijklmnop"), uint8(15)) // many small chunks

	f.Fuzz(func(t *testing.T, data []byte, numSplits uint8) {
		// Split data into multiple values using numSplits.
		if len(data) == 0 {
			return
		}
		n := min(int(numSplits)%16+1, len(data))

		values := make([][]byte, 0, n)
		chunkSize := max(len(data)/n, 1)
		for i := 0; i < len(data); i += chunkSize {
			end := min(i+chunkSize, len(data))
			values = append(values, data[i:end])
		}
		if len(values) == 0 {
			return
		}

		// Build tree - should not panic.
		root := merkle.Tree(values)

		// Build tree with proofs - should not panic and root should match.
		rootWithProofs, proofs := merkle.TreeWithProofs(values)
		if root != rootWithProofs {
			t.Fatalf("tree root mismatch: Tree()=%x, TreeWithProofs()=%x", root, rootWithProofs)
		}

		// Verify each proof.
		for i, proof := range proofs {
			valid, _ := merkle.VerifyProof(root, i, values[i], proof)
			if !valid {
				t.Fatalf("proof for index %d is invalid", i)
			}
		}

		// BatchTree should not panic and last entry should match root.
		batch := merkle.BatchTree(values)
		if len(batch) != len(values) {
			t.Fatalf("BatchTree returned %d entries, expected %d", len(batch), len(values))
		}
		if batch[len(batch)-1] != root {
			t.Fatalf("BatchTree last entry does not match Tree root")
		}
	})
}

// FuzzMerkleVerifyProof fuzzes proof verification with arbitrary inputs.
// Seeds include valid proofs from a real tree so the fuzzer can mutate them.
func FuzzMerkleVerifyProof(f *testing.F) {
	f.Add(
		[]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		0,
		[]byte("test"),
		[]byte{},
	)

	// Seed valid proofs from a real 4-element tree
	treeValues := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d")}
	root, proofs := merkle.TreeWithProofs(treeValues)
	for i, proof := range proofs {
		var proofBytes []byte
		for _, d := range proof {
			proofBytes = append(proofBytes, d[:]...)
		}
		f.Add(root[:], i, treeValues[i], proofBytes)
	}

	f.Fuzz(func(t *testing.T, rootBytes []byte, index int, value []byte, proofBytes []byte) {
		if len(rootBytes) != 32 {
			return
		}
		var root merkle.Digest
		copy(root[:], rootBytes)

		// Construct proofs from proofBytes (each proof is 32 bytes).
		proofBytes = proofBytes[:len(proofBytes)/32*32]
		proofs := make([]merkle.Digest, len(proofBytes)/32)
		for i := range proofs {
			copy(proofs[i][:], proofBytes[i*32:(i+1)*32])
		}

		// Should not panic with any input.
		_, _ = merkle.VerifyProof(root, index, value, proofs)
	})
}
