package alerts

import (
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxNameRunes    = 80   // per instance/monitor name, before escaping
	maxLinesPerMsg  = 10   // event lines per message; the rest become "and N more"
	maxStoredEvents = 50   // events kept per queued message (bounded memory)
	discordMaxRunes = 1900 // Discord's limit is 2000 characters
	ntfyMaxRunes    = 1000 // ntfy's limit is 4096 bytes; 1000 runes is at most 4000 bytes
	zeroWidthSpace  = "\u200b"
	ellipsis        = "…"
	alertTimeLayout = "2006-01-02 15:04 MST"
	ntfyTitle       = "Upyard alert"
)

// cleanText removes everything that can hide or reshape text: bidi and
// zero-width/format characters, control characters, private-use and invalid
// bytes. Every kind of whitespace (including newlines and line separators)
// becomes one space. The result is trimmed and limited to maxRunes runes
// (never splitting a character); a cut is marked with an ellipsis.
func cleanText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	pendingSpace := false
	n := 0
	truncated := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			pendingSpace = b.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r),
			unicode.Is(unicode.Cs, r), r == utf8.RuneError:
			continue
		}
		add := 1
		if pendingSpace {
			add = 2
		}
		if n+add > maxRunes {
			truncated = true
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			n++
			pendingSpace = false
		}
		b.WriteRune(r)
		n++
	}
	out := b.String()
	if truncated {
		out = strings.TrimRightFunc(out, unicode.IsSpace) + ellipsis
	}
	return out
}

// neutralize makes already cleaned text inert for the service: no automatic
// links (a zero-width space is placed after "." and ":"), and for Discord no
// mentions, channel/timestamp/emoji tags or markdown. ntfy messages are sent
// with markdown off, so only the link rules apply there.
func neutralize(s, typ string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '.', ':':
			b.WriteRune(r)
			b.WriteString(zeroWidthSpace)
		case '@', '<':
			if typ == TypeDiscord {
				b.WriteRune(r)
				b.WriteString(zeroWidthSpace)
			} else {
				b.WriteRune(r)
			}
		case '\\', '*', '_', '~', '`', '|', '>', '#', '[', ']', '(', ')', '{', '}', '!', '+', '-', '=':
			if typ == TypeDiscord {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// safeName cleans, limits and neutralizes one name for the destination type.
func safeName(s, typ string) string {
	return neutralize(cleanText(s, maxNameRunes), typ)
}

// limitRunes cuts s to at most max runes without splitting a character and
// without leaving a dangling escape character.
func limitRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	out := string(r[:max-1])
	for strings.HasSuffix(out, "\\") && !strings.HasSuffix(out, "\\\\") {
		out = strings.TrimSuffix(out, "\\")
	}
	return out + ellipsis
}

func maxRunesFor(typ string) int {
	if typ == TypeNtfy {
		return ntfyMaxRunes
	}
	return discordMaxRunes
}

// message is one queued unit of delivery: the events of one engine decision.
type message struct {
	events  []Event // at most maxStoredEvents, down kinds first
	more    int     // events beyond maxStoredEvents (only counted)
	created time.Time
	hasDown bool
}

func (m *message) count() int { return len(m.events) + m.more }

func isDownKind(k Kind) bool { return k == KindInstanceUnreachable || k == KindMonitorDown }

// newMessage builds a message from a decision's events (already ordered down
// first by the engine) with names bounded for memory.
func newMessage(events []Event, now time.Time) *message {
	m := &message{created: now}
	for _, e := range events {
		if isDownKind(e.Kind) {
			m.hasDown = true
		}
		if len(m.events) >= maxStoredEvents {
			m.more++
			continue
		}
		e.Instance = cleanText(e.Instance, maxNameRunes)
		e.Monitor = cleanText(e.Monitor, maxNameRunes)
		m.events = append(m.events, e)
	}
	return m
}

type line struct {
	text string
	n    int // events represented
}

// renderLines turns events into plain lines. With monitor names off, monitor
// events collapse into one line per instance and state.
func renderLines(d Destination, events []Event) []line {
	var lines []line
	type aggKey struct {
		kind Kind
		inst string
	}
	agg := map[aggKey]int{} // index into lines
	counts := map[aggKey]int{}
	firstAt := map[aggKey]time.Time{}
	for _, e := range events {
		inst := safeName(e.Instance, d.typ)
		ts := e.At.UTC().Format(alertTimeLayout)
		switch e.Kind {
		case KindInstanceUnreachable:
			lines = append(lines, line{"Instance " + inst + " is unreachable (" + ts + ")", 1})
		case KindInstanceRecovered:
			lines = append(lines, line{"Instance " + inst + " has recovered (" + ts + ")", 1})
		case KindMonitorDown, KindMonitorUp:
			if d.names {
				state := " is down ("
				if e.Kind == KindMonitorUp {
					state = " is up again ("
				}
				lines = append(lines, line{"Monitor " + safeName(e.Monitor, d.typ) + " on " + inst + state + ts + ")", 1})
				continue
			}
			k := aggKey{e.Kind, e.Instance}
			counts[k]++
			if i, ok := agg[k]; ok {
				lines[i].n++
				continue
			}
			agg[k] = len(lines)
			firstAt[k] = e.At
			lines = append(lines, line{"", 1})
		}
	}
	if !d.names {
		for k, i := range agg {
			inst := safeName(k.inst, d.typ)
			ts := firstAt[k].UTC().Format(alertTimeLayout)
			state := "down"
			if k.kind == KindMonitorUp {
				state = "up again"
			}
			if counts[k] == 1 {
				lines[i].text = "A monitor on " + inst + " is " + state + " (" + ts + ")"
			} else {
				lines[i].text = strconv.Itoa(counts[k]) + " monitors on " + inst + " are " + state + " (" + ts + ")"
			}
		}
	}
	return lines
}

func capSummary(n, perPeriod int) string {
	word := "alerts were"
	if n == 1 {
		word = "alert was"
	}
	return "and " + strconv.Itoa(n) + " more " + word + " not sent because the limit of " +
		strconv.Itoa(perPeriod) + " messages per period was reached."
}

// renderText builds the message body: event lines, "and N more" for events
// that do not fit, then the cap summary line when capped alerts are pending.
// The result never exceeds the destination's rune limit.
func renderText(d Destination, m *message, suppressed, perPeriod int) (title, text string) {
	lines := renderLines(d, m.events)
	extra := m.more
	budget := maxRunesFor(d.typ)
	tail := ""
	if suppressed > 0 {
		tail = capSummary(suppressed, perPeriod)
		budget -= utf8.RuneCountInString(tail) + 1
	}
	if len(lines) > maxLinesPerMsg {
		for _, l := range lines[maxLinesPerMsg:] {
			extra += l.n
		}
		lines = lines[:maxLinesPerMsg]
	}
	build := func(ls []line, ex int) string {
		parts := make([]string, 0, len(ls)+1)
		for _, l := range ls {
			parts = append(parts, l.text)
		}
		if ex > 0 {
			parts = append(parts, "and "+strconv.Itoa(ex)+" more.")
		}
		return strings.Join(parts, "\n")
	}
	body := build(lines, extra)
	for utf8.RuneCountInString(body) > budget && len(lines) > 1 {
		extra += lines[len(lines)-1].n
		lines = lines[:len(lines)-1]
		body = build(lines, extra)
	}
	body = limitRunes(body, budget)
	if tail != "" {
		if body == "" {
			body = tail
		} else {
			body += "\n" + tail
		}
	}
	title = ""
	if d.typ == TypeNtfy {
		title = ntfyTitle
	}
	return title, body
}
