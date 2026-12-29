package bridge

import "strings"

func validServiceDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	allNumeric := true
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c >= '0' && c <= '9' {
				continue
			}
			allNumeric = false
			if (c < 'a' || c > 'z') && c != '-' {
				return false
			}
		}
	}
	return !allNumeric
}
