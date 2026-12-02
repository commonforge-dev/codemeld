package permissions

import "strings"

const maxJournalLines = 1000

// systemd does not accept flag abbreviations.
var journalctlDenyFlags = []string{
	"-f", "--follow",
	"--vacuum-size", "--vacuum-time", "--vacuum-files",
	"--rotate", "--flush", "--sync", "--relinquish-var",
	"--setup-keys", "--verify",
	"--root", "-D", "--directory", "--file",
	"-M", "--machine", "--namespace",
	"--output-fields", "-o", "--output",
	"-e", "--pager-end",
}

func journalctlStageReadOnly(tokens []string) bool {
	for _, tok := range tokens[1:] {
		if stageMatchesDenyFlag(tok, journalctlDenyFlags, false) {
			return false
		}
	}
	hasNoPager := false
	hasBoundedLines := false
	i := 1
	for i < len(tokens) {
		tok := tokens[i]
		switch {
		case tok == "--no-pager":
			hasNoPager = true
			i++
		case tok == "-n" || tok == "--lines":
			if i+1 >= len(tokens) || !validPositiveBoundedInt(tokens[i+1], maxJournalLines) {
				return false
			}
			hasBoundedLines = true
			i += 2
		case strings.HasPrefix(tok, "--lines="):
			if !validPositiveBoundedInt(tok[len("--lines="):], maxJournalLines) {
				return false
			}
			hasBoundedLines = true
			i++
		case strings.HasPrefix(tok, "-n") && len(tok) > 2:
			if !validPositiveBoundedInt(tok[2:], maxJournalLines) {
				return false
			}
			hasBoundedLines = true
			i++
		case tok == "-u" || tok == "--unit" || tok == "-p" || tok == "--priority" || tok == "--since" || tok == "--until":
			if i+1 >= len(tokens) || tokens[i+1] == "" {
				return false
			}
			i += 2
		case strings.HasPrefix(tok, "--unit=") || strings.HasPrefix(tok, "--priority=") || strings.HasPrefix(tok, "--since=") || strings.HasPrefix(tok, "--until="):
			if eq := strings.IndexByte(tok, '='); eq+1 >= len(tok) {
				return false
			}
			i++
		case strings.HasPrefix(tok, "-u") && len(tok) > 2, strings.HasPrefix(tok, "-p") && len(tok) > 2:
			i++
		default:
			return false
		}
	}
	return hasNoPager && hasBoundedLines
}

const dmesgReadFlags = "HxTtkuredS"

const maxDmesgBufferBytes = 1 << 20

func dmesgStageReadOnly(tokens []string) bool {
	hasNoPager := false
	hasBoundedBuffer := false
	i := 1
	for i < len(tokens) {
		tok := tokens[i]
		if len(tok) < 2 || tok[0] != '-' {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			name := tok
			val := ""
			hasVal := false
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				name = tok[:eq]
				val = tok[eq+1:]
				hasVal = true
			}
			switch name {
			case "--nopager":
				if hasVal {
					return false
				}
				hasNoPager = true
				i++
			case "--buffer-size":
				if hasVal {
					if !validPositiveBoundedInt(val, maxDmesgBufferBytes) {
						return false
					}
					i++
				} else {
					if i+1 >= len(tokens) || !validPositiveBoundedInt(tokens[i+1], maxDmesgBufferBytes) {
						return false
					}
					i += 2
				}
				hasBoundedBuffer = true
			case "--human", "--decode", "--ctime", "--notime", "--kernel", "--userspace", "--raw", "--reltime", "--show-delta", "--syslog":
				if hasVal {
					return false
				}
				i++
			case "--level", "--facility":
				if hasVal {
					if val == "" {
						return false
					}
					i++
				} else {
					if i+1 >= len(tokens) || tokens[i+1] == "" {
						return false
					}
					i += 2
				}
			default:
				return false
			}
			continue
		}
		consumedValue := false
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			if c == 'P' {
				hasNoPager = true
				continue
			}
			if c == 's' {
				if tok[j+1:] != "" {
					if !validPositiveBoundedInt(tok[j+1:], maxDmesgBufferBytes) {
						return false
					}
				} else {
					if i+1 >= len(tokens) || !validPositiveBoundedInt(tokens[i+1], maxDmesgBufferBytes) {
						return false
					}
					consumedValue = true
				}
				hasBoundedBuffer = true
				break
			}
			if c == 'l' || c == 'f' {
				if tok[j+1:] != "" {
					break
				}
				if i+1 >= len(tokens) || tokens[i+1] == "" {
					return false
				}
				consumedValue = true
				break
			}
			if strings.IndexByte(dmesgReadFlags, c) < 0 {
				return false
			}
		}
		if consumedValue {
			i++
		}
		i++
	}
	return hasNoPager && hasBoundedBuffer
}

func topStageReadOnly(tokens []string) bool {
	hasBatch := false
	hasBoundedIterations := false
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 2 || tok[0] != '-' || strings.HasPrefix(tok, "--") {
			return false
		}
		flag := tok[:2]
		switch flag {
		case "-b", "-H", "-h", "-V", "-O":
			if len(tok) > 2 {
				return false
			}
			hasBatch = hasBatch || flag == "-b"
		case "-n", "-e", "-E", "-o", "-p":
			value := tok[2:]
			if value == "" {
				if i+1 >= len(tokens) {
					return false
				}
				value = tokens[i+1]
				i++
			}
			if !topValidValue(flag, value) {
				return false
			}
			hasBoundedIterations = hasBoundedIterations || flag == "-n"
		default:
			return false
		}
	}
	return hasBatch && hasBoundedIterations
}

func topValidValue(flag, value string) bool {
	switch flag {
	case "-n":
		return validPositiveBoundedInt(value, maxDiagCount)
	case "-p":
		return validPidList(value)
	case "-e":
		return len(value) == 1 && strings.IndexByte("kmgtp", value[0]) >= 0
	case "-E":
		return len(value) == 1 && strings.IndexByte("kmgtpe", value[0]) >= 0
	case "-o":
		return topValidSortField(value)
	default:
		return false
	}
}

func topValidSortField(value string) bool {
	if value != "" && (value[0] == '+' || value[0] == '-') {
		value = value[1:]
	}
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '%':
		default:
			return false
		}
	}
	return true
}
