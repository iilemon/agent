package main

// Only for compact JSON produced by json.Marshal on our Docker transport
// structs. Work in place on a private buffer, never on a shared snapshot.
// Skip string values (including escaped quotes), IDs used as map keys and
// the existing n/s/h edits. Values, empty vectors and nulls stay untouched.
func dockerKeys(raw []byte) []byte {
	dst := raw[:0]
	last := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		start := i + 1
		for i++; i < len(raw) && raw[i] != '"'; i++ {
			if raw[i] == '\\' {
				i++
			}
		}
		if i+1 >= len(raw) || raw[i+1] != ':' || i-start < 2 {
			continue
		}
		var k byte
		switch string(raw[start:i]) {
		case "compose":
			k = 'o'
		case "crash":
			k = 'x'
		case "restarts":
			k = 'r'
		case "network_mode":
			k = 'm'
		case "ports":
			k = 'p'
		case "created":
			k = 'c'
		case "started":
			k = 't'
		case "id":
			k = 'i'
		case "name":
			k = 'n'
		case "image":
			k = 'g'
		case "state":
			k = 's'
		case "health":
			k = 'h'
		case "IP":
			k = 'a'
		case "PublicPort":
			k = 'u'
		case "PrivatePort":
			k = 'd'
		case "Type":
			k = 'y'
		case "epoch":
			k = 'e'
		case "sampled":
			k = 'l'
		case "edit":
			k = 'j'
		case "full":
			k = 'f'
		case "upsert":
			k = 'u'
		case "remove":
			k = 'd'
		default:
			continue
		}
		dst = append(dst, raw[last:start]...)
		dst = append(dst, k)
		last = i
	}
	return append(dst, raw[last:]...)
}
