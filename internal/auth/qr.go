package auth

import (
	"errors"
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M,
// Versions 1..12) producing crisp, self-contained SVG markup with zero external
// dependencies.

type qrVersionSpec struct {
	version      int
	ecPerBlock   int
	group1Blocks int
	group1Data   int
	group2Blocks int
	group2Data   int
	alignCoords  []int
}

// ISO/IEC 18004 Table 9 (EC Level M) and Table E.1 (alignment pattern centers)
// for Versions 1 through 12 (up to 287 bytes in byte mode, covering all
// otpauth:// URIs).
var qrVersionsM = []qrVersionSpec{
	{version: 1, ecPerBlock: 10, group1Blocks: 1, group1Data: 16, alignCoords: nil},
	{version: 2, ecPerBlock: 16, group1Blocks: 1, group1Data: 28, alignCoords: []int{6, 18}},
	{version: 3, ecPerBlock: 26, group1Blocks: 1, group1Data: 44, alignCoords: []int{6, 22}},
	{version: 4, ecPerBlock: 18, group1Blocks: 2, group1Data: 32, alignCoords: []int{6, 26}},
	{version: 5, ecPerBlock: 24, group1Blocks: 2, group1Data: 43, alignCoords: []int{6, 30}},
	{version: 6, ecPerBlock: 16, group1Blocks: 4, group1Data: 27, alignCoords: []int{6, 34}},
	{version: 7, ecPerBlock: 18, group1Blocks: 4, group1Data: 31, alignCoords: []int{6, 22, 38}},
	{version: 8, ecPerBlock: 22, group1Blocks: 2, group1Data: 38, group2Blocks: 2, group2Data: 39, alignCoords: []int{6, 24, 42}},
	{version: 9, ecPerBlock: 22, group1Blocks: 3, group1Data: 36, group2Blocks: 2, group2Data: 37, alignCoords: []int{6, 26, 46}},
	{version: 10, ecPerBlock: 26, group1Blocks: 4, group1Data: 43, group2Blocks: 1, group2Data: 44, alignCoords: []int{6, 28, 50}},
	{version: 11, ecPerBlock: 30, group1Blocks: 1, group1Data: 50, group2Blocks: 4, group2Data: 51, alignCoords: []int{6, 30, 54}},
	{version: 12, ecPerBlock: 22, group1Blocks: 6, group1Data: 36, group2Blocks: 2, group2Data: 37, alignCoords: []int{6, 32, 58}},
}

func (s qrVersionSpec) totalDataBytes() int {
	return s.group1Blocks*s.group1Data + s.group2Blocks*s.group2Data
}

func (s qrVersionSpec) size() int {
	return 17 + 4*s.version
}

func (s qrVersionSpec) byteCountBits() int {
	if s.version <= 9 {
		return 8
	}
	return 16
}

// QRCode holds an encoded square boolean QR matrix (true = dark module).
type QRCode struct {
	Version int
	Size    int
	Mask    int
	Modules [][]bool
}

// EncodeQR encodes data into an ISO/IEC 18004 QR code (Byte mode, EC level M).
func EncodeQR(data []byte) (*QRCode, error) {
	if len(data) == 0 {
		return nil, errors.New("qr: data must not be empty")
	}

	var spec qrVersionSpec
	found := false
	for _, candidate := range qrVersionsM {
		headerBits := 4 + candidate.byteCountBits()
		totalBits := headerBits + len(data)*8
		if totalBits <= candidate.totalDataBytes()*8 {
			spec = candidate
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("qr: payload of %d bytes exceeds maximum supported capacity", len(data))
	}

	dataCW := buildByteModeDataCodewords(data, spec)
	interleaved := interleaveAndAddECC(dataCW, spec)

	size := spec.size()
	baseModules, isFunction := buildFunctionMatrix(spec)
	placeDataBits(baseModules, isFunction, interleaved)

	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestMatrix [][]bool

	for mask := 0; mask < 8; mask++ {
		candidate := cloneMatrix(baseModules)
		applyMask(candidate, isFunction, mask)
		writeFormatInfo(candidate, mask)
		if spec.version >= 7 {
			writeVersionInfo(candidate, spec.version)
		}
		p := evaluateMaskPenalty(candidate)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestMatrix = candidate
		}
	}

	return &QRCode{
		Version: spec.version,
		Size:    size,
		Mask:    bestMask,
		Modules: bestMatrix,
	}, nil
}

// RenderQRSVG renders payload as a self-contained SVG QR code with a 4-module
// quiet zone, white background, and single crisp dark path.
func RenderQRSVG(payload string) ([]byte, error) {
	qr, err := EncodeQR([]byte(payload))
	if err != nil {
		return nil, err
	}
	return qr.SVG(4), nil
}

// SVG renders the QR matrix into clean SVG markup using a single <path> for
// dark modules and an explicit white background (safe for both light and dark UI).
func (q *QRCode) SVG(quietZone int) []byte {
	if quietZone < 0 {
		quietZone = 4
	}
	dim := q.Size + 2*quietZone
	var b strings.Builder
	b.Grow(q.Size * q.Size * 4)
	fmt.Fprintf(&b,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="240" height="240" role="img" aria-label="Authenticator QR code" shape-rendering="crispEdges">`,
		dim, dim,
	)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+quietZone, y+quietZone)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return []byte(b.String())
}

type bitBuffer struct {
	bytes []byte
	bits  int
}

func (bb *bitBuffer) appendBits(val uint32, length int) {
	for i := length - 1; i >= 0; i-- {
		bit := (val >> uint(i)) & 1
		if bb.bits%8 == 0 {
			bb.bytes = append(bb.bytes, 0)
		}
		if bit == 1 {
			bb.bytes[len(bb.bytes)-1] |= 1 << uint(7-(bb.bits%8))
		}
		bb.bits++
	}
}

func buildByteModeDataCodewords(data []byte, spec qrVersionSpec) []byte {
	totalBytes := spec.totalDataBytes()
	totalBits := totalBytes * 8

	var bb bitBuffer
	bb.appendBits(0b0100, 4) // Byte mode indicator
	bb.appendBits(uint32(len(data)), spec.byteCountBits())
	for _, b := range data {
		bb.appendBits(uint32(b), 8)
	}

	// Terminator: up to 4 zero bits.
	termBits := totalBits - bb.bits
	if termBits > 4 {
		termBits = 4
	}
	if termBits > 0 {
		bb.appendBits(0, termBits)
	}

	// Pad to next byte boundary.
	if rem := bb.bits % 8; rem != 0 {
		bb.appendBits(0, 8-rem)
	}

	// Pad remaining codewords with alternating 0xEC and 0x11.
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(bb.bytes) < totalBytes; i++ {
		bb.bytes = append(bb.bytes, padBytes[i%2])
	}
	return bb.bytes
}

// GF(256) arithmetic with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		root := gfExp[i]
		next := make([]byte, len(poly)+1)
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		poly = next
	}
	return poly
}

func rsComputeECC(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

func interleaveAndAddECC(dataCW []byte, spec qrVersionSpec) []byte {
	numBlocks := spec.group1Blocks + spec.group2Blocks
	dataBlocks := make([][]byte, 0, numBlocks)
	eccBlocks := make([][]byte, 0, numBlocks)

	offset := 0
	for i := 0; i < spec.group1Blocks; i++ {
		blk := dataCW[offset : offset+spec.group1Data]
		offset += spec.group1Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsComputeECC(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.group2Blocks; i++ {
		blk := dataCW[offset : offset+spec.group2Data]
		offset += spec.group2Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsComputeECC(blk, spec.ecPerBlock))
	}

	maxDataLen := spec.group1Data
	if spec.group2Blocks > 0 && spec.group2Data > maxDataLen {
		maxDataLen = spec.group2Data
	}

	out := make([]byte, 0, len(dataCW)+numBlocks*spec.ecPerBlock)
	for col := 0; col < maxDataLen; col++ {
		for _, blk := range dataBlocks {
			if col < len(blk) {
				out = append(out, blk[col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for _, ecc := range eccBlocks {
			out = append(out, ecc[col])
		}
	}
	return out
}

func buildFunctionMatrix(spec qrVersionSpec) (modules [][]bool, isFunc [][]bool) {
	n := spec.size()
	modules = make([][]bool, n)
	isFunc = make([][]bool, n)
	for y := 0; y < n; y++ {
		modules[y] = make([]bool, n)
		isFunc[y] = make([]bool, n)
	}

	setFunc := func(x, y int, dark bool) {
		if x < 0 || y < 0 || x >= n || y >= n {
			return
		}
		modules[y][x] = dark
		isFunc[y][x] = true
	}

	// Timing patterns (row 6 and column 6).
	for i := 0; i < n; i++ {
		setFunc(i, 6, i%2 == 0)
		setFunc(6, i, i%2 == 0)
	}

	// Three 7x7 finder patterns with 1-module white separators.
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := maxInt(absInt(dx), absInt(dy))
				dark := dist != 2 && dist != 4
				setFunc(cx+dx, cy+dy, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(n-4, 3)
	drawFinder(3, n-4)

	// Alignment patterns (5x5), skipping centers overlapping finder patterns.
	coords := spec.alignCoords
	for i, cy := range coords {
		for j, cx := range coords {
			if (i == 0 && j == 0) || (i == 0 && j == len(coords)-1) || (i == len(coords)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := maxInt(absInt(dx), absInt(dy))
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format information areas and dark module (8, 4*version + 9).
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(n-1-i, 8, false)
		setFunc(8, n-1-i, false)
	}
	setFunc(8, n-8, true) // Mandatory dark module

	// Reserve version information blocks for Version >= 7.
	if spec.version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				setFunc(n-11+j, i, false)
				setFunc(i, n-11+j, false)
			}
		}
	}

	return modules, isFunc
}

func placeDataBits(modules, isFunc [][]bool, codewords []byte) {
	n := len(modules)
	bitIdx := 0
	totalBits := len(codewords) * 8

	upward := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5 // Skip vertical timing column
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
				dark := false
				if bitIdx < totalBits {
					b := codewords[bitIdx/8]
					dark = ((b >> uint(7-(bitIdx%8))) & 1) == 1
				}
				modules[y][x] = dark
				bitIdx++
			}
		}
		upward = !upward
	}
}

func applyMask(modules, isFunc [][]bool, mask int) {
	n := len(modules)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if isFunc[y][x] {
				continue
			}
			invert := false
			switch mask {
			case 0:
				invert = (y+x)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (y+x)%3 == 0
			case 4:
				invert = (y/2+x/3)%2 == 0
			case 5:
				invert = (y*x)%2+(y*x)%3 == 0
			case 6:
				invert = ((y*x)%2+(y*x)%3)%2 == 0
			case 7:
				invert = ((y+x)%2+(y*x)%3)%2 == 0
			}
			if invert {
				modules[y][x] = !modules[y][x]
			}
		}
	}
}

func formatBitsForMaskM(mask int) uint16 {
	// EC Level M = 00 (2 bits), followed by 3-bit mask.
	data := uint16(mask & 0x07)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return ((data << 10) | rem) ^ 0x5412
}

func writeFormatInfo(modules [][]bool, mask int) {
	n := len(modules)
	bits := formatBitsForMaskM(mask)

	// Bit 0 is LSB, bit 14 is MSB.
	bitAt := func(i int) bool {
		return ((bits >> uint(i)) & 1) == 1
	}

	// Copy 1: around top-left finder pattern.
	for i := 0; i <= 5; i++ {
		modules[i][8] = bitAt(i)
	}
	modules[7][8] = bitAt(6)
	modules[8][8] = bitAt(7)
	modules[8][7] = bitAt(8)
	for i := 9; i < 15; i++ {
		modules[8][14-i] = bitAt(i)
	}

	// Copy 2: top-right and bottom-left.
	for i := 0; i < 8; i++ {
		modules[8][n-1-i] = bitAt(i)
	}
	for i := 8; i < 15; i++ {
		modules[n-15+i][8] = bitAt(i)
	}
	modules[n-8][8] = true // Mandatory dark module
}

func versionBits(version int) uint32 {
	rem := uint32(version)
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	return (uint32(version) << 12) | rem
}

func writeVersionInfo(modules [][]bool, version int) {
	n := len(modules)
	bits := versionBits(version)
	for i := 0; i < 18; i++ {
		dark := ((bits >> uint(i)) & 1) == 1
		a := n - 11 + (i % 3)
		b := i / 3
		modules[b][a] = dark
		modules[a][b] = dark
	}
}

func evaluateMaskPenalty(m [][]bool) int {
	n := len(m)
	penalty := 0

	// Rule 1: Adjacent modules in row/column with same color (>= 5).
	for y := 0; y < n; y++ {
		runColor := m[y][0]
		runLen := 1
		for x := 1; x < n; x++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[y][x]
				runLen = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		runColor := m[0][x]
		runLen := 1
		for y := 1; y < n; y++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[y][x]
				runLen = 1
			}
		}
	}

	// Rule 2: 2x2 blocks of same color.
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := m[y][x]
			if c == m[y][x+1] && c == m[y+1][x] && c == m[y+1][x+1] {
				penalty += 3
			}
		}
	}

	// Rule 3: Finder-like 1:1:3:1:1 patterns with 4 light modules on either side.
	isFinderPattern := func(line []bool, start int) bool {
		// Pattern A: 10111010000 or Pattern B: 00001011101
		patA := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
		patB := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
		matchA, matchB := true, true
		for i := 0; i < 11; i++ {
			v := line[start+i]
			if v != patA[i] {
				matchA = false
			}
			if v != patB[i] {
				matchB = false
			}
		}
		return matchA || matchB
	}
	for y := 0; y < n; y++ {
		for x := 0; x <= n-11; x++ {
			if isFinderPattern(m[y], x) {
				penalty += 40
			}
		}
	}
	col := make([]bool, n)
	for x := 0; x < n; x++ {
		for y := 0; y < n; y++ {
			col[y] = m[y][x]
		}
		for y := 0; y <= n-11; y++ {
			if isFinderPattern(col, y) {
				penalty += 40
			}
		}
	}

	// Rule 4: Balance of dark vs light modules.
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if m[y][x] {
				dark++
			}
		}
	}
	total := n * n
	k := absInt(dark*20-total*10) / total
	penalty += k * 10
	return penalty
}

func cloneMatrix(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = make([]bool, len(src[i]))
		copy(dst[i], src[i])
	}
	return dst
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
