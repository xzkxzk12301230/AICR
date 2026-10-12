package scan

// A closure/anonymous type is not executed just because its enclosing method
// runs. Leave it for source review, never fabricate a direct call/taint edge.
func semanticNestedBodyEnd(m *semanticMethod, at int) int {
	t := m.class.source.tokens
	trigger := t[at].text == "class" || t[at].text == "interface"
	if m.class.source.language == "php" {
		trigger = trigger || t[at].text == "function" || t[at].text == "fn"
	} else {
		trigger = trigger || t[at].text == "->"
		// new Type(...) { ... }, including constructor arguments.
		if t[at].text == "new" {
			for k := at + 1; k < m.end; k++ {
				if t[k].text == "(" && t[k].pair > k {
					end := t[k].pair + 1
					if end < m.end && t[end].text == "{" && t[end].pair > end {
						return t[end].pair
					}
					break
				}
				if t[k].text == ";" {
					break
				}
			}
		}
	}
	if !trigger || at > 0 && t[at-1].text == "::" {
		return at
	}
	for k := at + 1; k < m.end; k++ {
		if t[k].text == "{" && t[k].pair > k {
			return t[k].pair
		}
		if t[k].text == ";" || t[k].text == "," {
			return k - 1
		}
		if t[k].text == "(" && t[k].pair > k {
			k = t[k].pair
		}
	}
	return at
}
