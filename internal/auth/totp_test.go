package auth

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238VectorsAndClockSkew(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test secret ("12345678901234567890", 20 bytes = 160 bits).
	rfcSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

	// RFC 6238 Appendix B 8-digit SHA-1 vectors truncated to last 6 digits.
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, v := range vectors {
		got, err := GenerateTOTPCode(rfcSecret, time.Unix(v.unix, 0).UTC())
		if err != nil {
			t.Fatalf("GenerateTOTPCode(%d): %v", v.unix, err)
		}
		if got != v.want {
			t.Errorf("GenerateTOTPCode(%d) = %q, want %q", v.unix, got, v.want)
		}
	}

	// Clock skew: +/-1 step accepted, +/-2 steps rejected.
	baseTime := time.Date(2026, 12, 28, 12, 0, 15, 0, time.UTC)
	baseStep := TOTPTimeStep(baseTime)

	for _, delta := range []int64{-2, -1, 0, 1, 2} {
		codeTime := baseTime.Add(time.Duration(delta*TOTPPeriodSeconds) * time.Second)
		code, err := GenerateTOTPCode(rfcSecret, codeTime)
		if err != nil {
			t.Fatalf("GenerateTOTPCode(delta=%d): %v", delta, err)
		}
		step, ok := VerifyTOTPCode(rfcSecret, code, baseTime)
		wantOK := delta >= -1 && delta <= 1
		if ok != wantOK {
			t.Errorf("VerifyTOTPCode(delta=%d): ok=%v, want %v", delta, ok, wantOK)
		}
		if wantOK && step != baseStep+delta {
			t.Errorf("VerifyTOTPCode(delta=%d): step=%d, want %d", delta, step, baseStep+delta)
		}
	}

	// Accepts spaces/hyphens in user input, rejects wrong length or non-digits.
	curCode, _ := GenerateTOTPCode(rfcSecret, baseTime)
	if _, ok := VerifyTOTPCode(rfcSecret, curCode[:3]+" "+curCode[3:], baseTime); !ok {
		t.Error("VerifyTOTPCode should accept spaced 6-digit code")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345a"} {
		if _, ok := VerifyTOTPCode(rfcSecret, bad, baseTime); ok {
			t.Errorf("VerifyTOTPCode should reject malformed code %q", bad)
		}
	}
}

func TestTOTPSecretGenerationURIAndReplayGuard(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	raw, err := ValidateTOTPSecret(sec)
	if err != nil {
		t.Fatalf("ValidateTOTPSecret: %v", err)
	}
	if len(raw) < TOTPSecretBytes {
		t.Fatalf("secret length = %d bytes, want >= %d (160 bits)", len(raw), TOTPSecretBytes)
	}

	// Short secret (< 160 bits) must be rejected.
	shortSec := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(make([]byte, 10))
	if _, err := ValidateTOTPSecret(shortSec); err == nil {
		t.Fatal("ValidateTOTPSecret should reject < 160-bit secret")
	}

	uri, err := BuildOTPAuthURI("Upyard", "admin", sec)
	if err != nil {
		t.Fatalf("BuildOTPAuthURI: %v", err)
	}
	for _, want := range []string{
		"otpauth://totp/Upyard:admin?",
		"secret=" + sec,
		"issuer=Upyard",
		"algorithm=SHA1",
		"digits=6",
		"period=30",
	} {
		if !strings.Contains(uri, want) {
			t.Errorf("otpauth URI missing %q: %s", want, uri)
		}
	}

	// Replay guard rejects duplicate use in same window and rejects earlier skewed step.
	guard := NewTOTPReplayGuard()
	t0 := time.Date(2026, 12, 28, 15, 0, 10, 0, time.UTC)
	code0, _ := GenerateTOTPCode(sec, t0)
	codePrev, _ := GenerateTOTPCode(sec, t0.Add(-30*time.Second))
	codeNext, _ := GenerateTOTPCode(sec, t0.Add(30*time.Second))

	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, code0, t0); !ok || replayed {
		t.Fatalf("first use of code0: ok=%v replayed=%v, want ok=true replayed=false", ok, replayed)
	}
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, code0, t0); ok || !replayed {
		t.Fatalf("replay of code0 at same time: ok=%v replayed=%v, want ok=false replayed=true", ok, replayed)
	}
	// Still rejected even 20s later in the next step when code0 would match -1 skew!
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, code0, t0.Add(30*time.Second)); ok || !replayed {
		t.Fatalf("replay of code0 via -1 skew: ok=%v replayed=%v, want ok=false replayed=true", ok, replayed)
	}
	// Earlier skewed step (step-1) is also rejected after step was consumed.
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, codePrev, t0); ok || !replayed {
		t.Fatalf("older step after current step: ok=%v replayed=%v, want ok=false replayed=true", ok, replayed)
	}
	// Next step succeeds.
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, codeNext, t0.Add(30*time.Second)); !ok || replayed {
		t.Fatalf("next window codeNext: ok=%v replayed=%v, want ok=true replayed=false", ok, replayed)
	}
}

func TestRecoveryCodesEntropyNormalizationAndVerification(t *testing.T) {
	plains, hashes, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plains) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("got %d plains / %d hashes, want %d", len(plains), len(hashes), RecoveryCodeCount)
	}

	seen := make(map[string]struct{}, len(plains))
	for i, code := range plains {
		if _, dup := seen[code]; dup {
			t.Fatalf("duplicate recovery code generated: %q", code)
		}
		seen[code] = struct{}{}
		// Format XXXX-XXXX-XXXX-XXXX (16 Crockford Base32 chars = 80 bits >= 64 bits).
		if len(code) != 19 || code[4] != '-' || code[9] != '-' || code[14] != '-' {
			t.Errorf("unexpected recovery code format: %q", code)
		}
		if strings.Contains(hashes[i], code) {
			t.Errorf("hash must not contain plaintext recovery code")
		}
		if !strings.HasPrefix(hashes[i], "sha256$") {
			t.Errorf("unexpected hash format: %q", hashes[i])
		}
		if !VerifyRecoveryCode(code, hashes[i]) {
			t.Errorf("VerifyRecoveryCode failed for exact code %d", i)
		}
		// Lowercase without hyphens and with whitespace must verify.
		messy := "  " + strings.ToLower(strings.ReplaceAll(code, "-", " ")) + "\n"
		if !VerifyRecoveryCode(messy, hashes[i]) {
			t.Errorf("VerifyRecoveryCode failed for normalized code %d", i)
		}
		// Wrong code must fail.
		if VerifyRecoveryCode("0000-0000-0000-0000", hashes[i]) && code != "0000-0000-0000-0000" {
			t.Errorf("wrong recovery code unexpectedly matched hash %d", i)
		}
		if idx := MatchRecoveryCodeIndex(code, hashes); idx != i {
			t.Errorf("MatchRecoveryCodeIndex(%d) = %d, want %d", i, idx, i)
		}
	}

	// Crockford ambiguity normalization: O->0, I->1, L->1.
	norm, ok := NormalizeRecoveryCode("o1il-0000-aaaa-bbbb")
	if !ok || norm != "01110000AAAABBBB" {
		t.Errorf("NormalizeRecoveryCode ambiguity mapping = (%q, %v), want (01110000AAAABBBB, true)", norm, ok)
	}
}

func TestStoreKeyDecodeAndEncryptDecrypt(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	hexKey := hex.EncodeToString(rawKey)
	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	b64URLKey := base64.RawURLEncoding.EncodeToString(rawKey)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"hex", hexKey + "\n"},
		{"std-base64", b64Key},
		{"raw-url-base64", b64URLKey},
	} {
		got, err := DecodeStoreKey(tc.raw)
		if err != nil {
			t.Fatalf("DecodeStoreKey(%s): %v", tc.name, err)
		}
		if !bytes.Equal(got, rawKey) {
			t.Errorf("DecodeStoreKey(%s) mismatch", tc.name)
		}
	}

	for _, bad := range []string{"", "too-short", "zzzz", hex.EncodeToString(make([]byte, 16))} {
		if _, err := DecodeStoreKey(bad); err == nil {
			t.Errorf("DecodeStoreKey(%q) should fail", bad)
		}
	}

	sec, _ := GenerateTOTPSecret()
	enc1, err := EncryptTOTPSecret(rawKey, "admin", sec)
	if err != nil {
		t.Fatalf("EncryptTOTPSecret: %v", err)
	}
	enc2, err := EncryptTOTPSecret(rawKey, "admin", sec)
	if err != nil {
		t.Fatalf("EncryptTOTPSecret(2): %v", err)
	}
	if enc1 == enc2 {
		t.Error("two encryptions of same secret must use distinct random nonces")
	}
	if strings.Contains(enc1, sec) {
		t.Error("encrypted secret must not contain plaintext base32 secret")
	}

	dec, err := DecryptTOTPSecret(rawKey, "admin", enc1)
	if err != nil {
		t.Fatalf("DecryptTOTPSecret: %v", err)
	}
	if dec != sec {
		t.Errorf("decrypted secret mismatch")
	}

	// Wrong username AAD must fail decryption.
	if _, err := DecryptTOTPSecret(rawKey, "otheruser", enc1); err == nil {
		t.Error("DecryptTOTPSecret should fail with wrong username AAD")
	}
	// Wrong key must fail decryption.
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	if _, err := DecryptTOTPSecret(wrongKey, "admin", enc1); err == nil {
		t.Error("DecryptTOTPSecret should fail with wrong key")
	}
}

func TestQRCodeEncoderAndDecoderRoundTrip(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	shortURI, err := BuildOTPAuthURI("Upyard", "admin", sec)
	if err != nil {
		t.Fatal(err)
	}
	longURI, err := BuildOTPAuthURI("Upyard", strings.Repeat("a", 60), sec)
	if err != nil {
		t.Fatal(err)
	}

	payloads := []string{
		"hello",
		shortURI,
		longURI,
	}

	for _, payload := range payloads {
		qr, err := EncodeQR([]byte(payload))
		if err != nil {
			t.Fatalf("EncodeQR(%d bytes): %v", len(payload), err)
		}
		if qr.Size != 17+4*qr.Version {
			t.Fatalf("unexpected QR size %d for version %d", qr.Size, qr.Version)
		}
		// Verify finder patterns in 3 corners.
		for _, origin := range [][2]int{{0, 0}, {qr.Size - 7, 0}, {0, qr.Size - 7}} {
			for dy := 0; dy < 7; dy++ {
				for dx := 0; dx < 7; dx++ {
					outer := dx == 0 || dx == 6 || dy == 0 || dy == 6
					inner := dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4
					want := outer || inner
					if qr.Modules[origin[1]+dy][origin[0]+dx] != want {
						t.Fatalf("finder pattern mismatch at (%d,%d)", origin[0]+dx, origin[1]+dy)
					}
				}
			}
		}

		// Verify format info copies match and decode back to EC=M and qr.Mask.
		if gotBits := readFormatCopy1(qr.Modules); gotBits != formatBitsForMaskM(qr.Mask) {
			t.Fatalf("format copy 1 = %015b, want %015b", gotBits, formatBitsForMaskM(qr.Mask))
		}
		if gotBits := readFormatCopy2(qr.Modules); gotBits != formatBitsForMaskM(qr.Mask) {
			t.Fatalf("format copy 2 = %015b, want %015b", gotBits, formatBitsForMaskM(qr.Mask))
		}

		// Unmask matrix, extract interleaved codewords, verify Reed-Solomon syndromes == 0,
		// and decode exact original byte payload.
		decoded, err := decodeQRForTest(qr)
		if err != nil {
			t.Fatalf("decodeQRForTest(version=%d, len=%d): %v", qr.Version, len(payload), err)
		}
		if string(decoded) != payload {
			t.Fatalf("decoded QR payload = %q, want %q", string(decoded), payload)
		}

		// Verify SVG output is clean, self-contained, and contains no scripts.
		svg, err := RenderQRSVG(payload)
		if err != nil {
			t.Fatalf("RenderQRSVG: %v", err)
		}
		svgStr := string(svg)
		if !strings.HasPrefix(svgStr, "<svg ") || !strings.HasSuffix(svgStr, "</svg>") {
			t.Errorf("unexpected SVG envelope")
		}
		if strings.Contains(strings.ToLower(svgStr), "<script") {
			t.Errorf("SVG must not contain script elements")
		}
	}
}

func readFormatCopy1(m [][]bool) uint16 {
	var bits uint16
	setBit := func(i int, v bool) {
		if v {
			bits |= 1 << uint(i)
		}
	}
	for i := 0; i <= 5; i++ {
		setBit(i, m[i][8])
	}
	setBit(6, m[7][8])
	setBit(7, m[8][8])
	setBit(8, m[8][7])
	for i := 9; i < 15; i++ {
		setBit(i, m[8][14-i])
	}
	return bits
}

func readFormatCopy2(m [][]bool) uint16 {
	n := len(m)
	var bits uint16
	setBit := func(i int, v bool) {
		if v {
			bits |= 1 << uint(i)
		}
	}
	for i := 0; i < 8; i++ {
		setBit(i, m[8][n-1-i])
	}
	for i := 8; i < 15; i++ {
		setBit(i, m[n-15+i][8])
	}
	return bits
}

func decodeQRForTest(qr *QRCode) ([]byte, error) {
	spec := qrVersionsM[qr.Version-1]
	_, isFunc := buildFunctionMatrix(spec)
	unmasked := cloneMatrix(qr.Modules)
	applyMask(unmasked, isFunc, qr.Mask)

	n := qr.Size
	numBlocks := spec.group1Blocks + spec.group2Blocks
	totalCW := spec.totalDataBytes() + numBlocks*spec.ecPerBlock
	rawCW := make([]byte, totalCW)

	bitIdx := 0
	upward := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := 0; step < n; step++ {
			y := step
			if upward {
				y = n - 1 - step
			}
			for colOffset := 0; colOffset < 2; colOffset++ {
				x := right - colOffset
				if isFunc[y][x] {
					continue
				}
				if bitIdx < totalCW*8 && unmasked[y][x] {
					rawCW[bitIdx/8] |= 1 << uint(7-(bitIdx%8))
				}
				bitIdx++
			}
		}
		upward = !upward
	}

	// De-interleave data and ECC blocks and verify RS parity matches exactly.
	dataBlocks := make([][]byte, numBlocks)
	for i := 0; i < spec.group1Blocks; i++ {
		dataBlocks[i] = make([]byte, spec.group1Data)
	}
	for i := 0; i < spec.group2Blocks; i++ {
		dataBlocks[spec.group1Blocks+i] = make([]byte, spec.group2Data)
	}
	eccBlocks := make([][]byte, numBlocks)
	for i := 0; i < numBlocks; i++ {
		eccBlocks[i] = make([]byte, spec.ecPerBlock)
	}

	pos := 0
	maxData := spec.group1Data
	if spec.group2Blocks > 0 && spec.group2Data > maxData {
		maxData = spec.group2Data
	}
	for col := 0; col < maxData; col++ {
		for b := 0; b < numBlocks; b++ {
			if col < len(dataBlocks[b]) {
				dataBlocks[b][col] = rawCW[pos]
				pos++
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < numBlocks; b++ {
			eccBlocks[b][col] = rawCW[pos]
			pos++
		}
	}

	var dataCW []byte
	for b := 0; b < numBlocks; b++ {
		wantECC := rsComputeECC(dataBlocks[b], spec.ecPerBlock)
		if !bytes.Equal(wantECC, eccBlocks[b]) {
			return nil, ErrInvalidTOTPSecret // RS parity mismatch
		}
		dataCW = append(dataCW, dataBlocks[b]...)
	}

	// Parse Byte mode header and payload bits.
	readBits := func(offset, width int) int {
		v := 0
		for i := 0; i < width; i++ {
			idx := offset + i
			bit := (dataCW[idx/8] >> uint(7-(idx%8))) & 1
			v = (v << 1) | int(bit)
		}
		return v
	}
	mode := readBits(0, 4)
	if mode != 0b0100 {
		return nil, ErrInvalidTOTPSecret
	}
	countBits := spec.byteCountBits()
	length := readBits(4, countBits)
	out := make([]byte, length)
	bitOff := 4 + countBits
	for i := 0; i < length; i++ {
		out[i] = byte(readBits(bitOff+i*8, 8))
	}
	return out, nil
}

func TestTOTPReplayGuardLoadLastSteps(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 29, 10, 0, 10, 0, time.UTC)

	// Fresh guard + persisted steps: previously consumed codes are replays.
	guard := NewTOTPReplayGuard()
	guard.LoadLastSteps(map[string]int64{
		"admin": TOTPTimeStep(t0),
		"alice": TOTPTimeStep(t0) - 5,
		"  ":    12, // empty after normalization: ignored
		"bob":   -3, // negative: ignored
	})
	codeAdmin, _ := GenerateTOTPCode(sec, t0)
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, codeAdmin, t0); ok || !replayed {
		t.Fatalf("code at persisted step must replay: ok=%v replayed=%v", ok, replayed)
	}
	nextCode, _ := GenerateTOTPCode(sec, t0.Add(30*time.Second))
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, nextCode, t0.Add(30*time.Second)); !ok || replayed {
		t.Fatalf("code after persisted step must be fresh: ok=%v replayed=%v", ok, replayed)
	}

	// LoadLastSteps never moves a marker backwards (monotonic merge).
	guard.LoadLastSteps(map[string]int64{"admin": TOTPTimeStep(t0) - 100})
	codeNext2, _ := GenerateTOTPCode(sec, t0.Add(60*time.Second))
	if _, ok, replayed := guard.VerifyAndConsume("admin", sec, codeNext2, t0.Add(60*time.Second)); !ok || replayed {
		t.Fatalf("stale loaded step must not brick fresh codes: ok=%v replayed=%v", ok, replayed)
	}

	// Usenames are normalized on load.
	guard2 := NewTOTPReplayGuard()
	guard2.LoadLastSteps(map[string]int64{" alice ": TOTPTimeStep(t0)})
	codeAlice, _ := GenerateTOTPCode(sec, t0)
	if _, ok, replayed := guard2.VerifyAndConsume("alice", sec, codeAlice, t0); ok || !replayed {
		t.Fatalf("whitespace-padded username must hydrate its step: ok=%v replayed=%v", ok, replayed)
	}
}
