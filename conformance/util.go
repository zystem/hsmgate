package main

import (
	"sort"
	"strconv"
	"strings"
)

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func joinLines(l []string) string { return strings.Join(l, "\n") }

func itoa(n int) string { return strconv.Itoa(n) }
