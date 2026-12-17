package iamdir

import (
	"slices"
	"testing"
)

func TestDeptPath(t *testing.T) {
	for _, tc := range []struct {
		parent string
		id     int64
		want   string
	}{
		{"", 1, "/1/"},
		{"/1/", 3, "/1/3/"},
		{"/1/3/", 12, "/1/3/12/"},
		{"", 0, ""},
		{"", -4, ""},
		{"/1/", 0, ""},
		{"1/", 3, ""},    // not a path
		{"/1", 3, ""},    // not a path
		{"/1//", 3, ""},  // empty segment
		{"/a/", 3, ""},   // not a number
		{"/1/3/", 1, ""}, // a department cannot be below itself
		{"/1/3/", 3, ""},
	} {
		if got := DeptPath(tc.parent, tc.id); got != tc.want {
			t.Errorf("DeptPath(%q, %d) = %q, want %q", tc.parent, tc.id, got, tc.want)
		}
	}
}

func TestPathIDs(t *testing.T) {
	for path, want := range map[string][]int64{
		"/1/":                    {1},
		"/1/3/12/":               {1, 3, 12},
		"/9223372036854775807/":  {9223372036854775807},
		"/1001/1002/1003/1004/":  {1001, 1002, 1003, 1004},
		"":                       nil,
		"/":                      nil,
		"//":                     nil,
		"1/3/12":                 nil,
		"/1/3/12":                nil,
		"1/3/12/":                nil,
		"/1//12/":                nil,
		"/1/03/12/":              nil,
		"/1/-3/12/":              nil,
		"/1/+3/12/":              nil,
		"/1/3 /12/":              nil,
		"/1/x/12/":               nil,
		"/1/3/1/":                nil, // a cycle
		"/0/":                    nil,
		"/9223372036854775808/":  nil,
		"/1/3/12/%":              nil,
		"/1/3/12/ ":              nil,
		"/１/":                    nil,
		"/1/3.0/":                nil,
		"/99999999999999999999/": nil,
	} {
		if got := PathIDs(path); !slices.Equal(got, want) || (want == nil) != (got == nil) {
			t.Errorf("PathIDs(%q) = %v, want %v", path, got, want)
		}
	}
	// Round trip with DeptPath.
	path := ""
	for _, id := range []int64{7, 70, 700} {
		path = DeptPath(path, id)
	}
	if path != "/7/70/700/" || !slices.Equal(PathIDs(path), []int64{7, 70, 700}) {
		t.Fatalf("round trip: %q", path)
	}
}

func TestInSubtree(t *testing.T) {
	for _, tc := range []struct {
		ancestor, path string
		want           bool
	}{
		{"/1/", "/1/", true}, // a department is in its own subtree
		{"/1/", "/1/3/", true},
		{"/1/", "/1/3/12/", true},
		{"/1/3/", "/1/3/12/", true},
		{"/1/3/", "/1/", false},      // the parent is not below the child
		{"/1/3/", "/1/5/", false},    // a sibling
		{"/1/", "/12/", false},       // "/1" is a prefix of "/12" as text only
		{"/1/3/", "/1/31/", false},   // likewise one level down
		{"/3/", "/1/3/", false},      // the same ID elsewhere in the chain
		{"/1/3/", "/2/1/3/", false},  // a suffix is not a prefix
		{"", "/1/", false},           // an empty ancestor matches nothing
		{"/", "/1/", false},          // nor does a bare slash
		{"/1", "/1/3/", false},       // malformed ancestor
		{"/1/", "/1/3", false},       // malformed path
		{"/1/", "", false},           //
		{"/1/%/", "/1/3/", false},    // nothing is a wildcard
		{"/1001/", "/1001/7/", true}, //
	} {
		if got := InSubtree(tc.ancestor, tc.path); got != tc.want {
			t.Errorf("InSubtree(%q, %q) = %v, want %v", tc.ancestor, tc.path, got, tc.want)
		}
	}
}

func TestSubtreeLike(t *testing.T) {
	if got := SubtreeLike("/1/3/"); got != "/1/3/%" {
		t.Fatalf("SubtreeLike: %q", got)
	}
	// A malformed path must never turn into "everything".
	for _, bad := range []string{"", "/", "%", "/%/", "/1", "1/", "/1/_/", `/1/\/`, "/1/3/%"} {
		got := SubtreeLike(bad)
		if got == "%" || got == "" || got == bad+"%" || like(got, "/1/") || like(got, "/1/3/") || like(got, "") {
			t.Errorf("SubtreeLike(%q) = %q must select nothing", bad, got)
		}
	}
	// The pattern and InSubtree agree.
	paths := []string{"/1/", "/1/3/", "/1/3/12/", "/1/31/", "/12/", "/2/1/3/", "/1/5/"}
	for _, ancestor := range paths {
		pattern := SubtreeLike(ancestor)
		for _, path := range paths {
			if like(pattern, path) != InSubtree(ancestor, path) {
				t.Errorf("LIKE %q and InSubtree(%q, …) disagree about %q", pattern, ancestor, path)
			}
		}
	}
}

// like evaluates an SQL LIKE pattern with the backslash as escape character.
func like(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '%':
		for i := 0; i <= len(s); i++ {
			if like(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '_':
		return s != "" && like(pattern[1:], s[1:])
	case '\\':
		if len(pattern) > 1 {
			return s != "" && s[0] == pattern[1] && like(pattern[2:], s[1:])
		}
	}
	return s != "" && s[0] == pattern[0] && like(pattern[1:], s[1:])
}

func TestAncestorsOf(t *testing.T) {
	for _, tc := range []struct {
		paths []string
		want  []int64
	}{
		{nil, nil},
		{[]string{"/1/3/12/"}, []int64{1, 3, 12}},
		{[]string{"/1/3/12/", "/1/5/"}, []int64{1, 3, 12, 5}},
		{[]string{"/1/3/12/", "/1/3/"}, []int64{1, 3, 12}},
		{[]string{"/1/3/12/", "/1/3/12/"}, []int64{1, 3, 12}},
		{[]string{"/1/3/12/", "", "bad", "/2/"}, []int64{1, 3, 12, 2}},
		{[]string{"", "/"}, nil},
	} {
		if got := AncestorsOf(tc.paths); !slices.Equal(got, tc.want) {
			t.Errorf("AncestorsOf(%q) = %v, want %v", tc.paths, got, tc.want)
		}
	}

	// "In department D or below": a member of legal (12, under 3, under 1)
	// and of sales (5, under 1).
	member := AncestorsOf([]string{"/1/3/12/", "/1/5/"})
	for dept, want := range map[int64]bool{1: true, 3: true, 12: true, 5: true, 4: false, 31: false, 120: false} {
		if slices.Contains(member, dept) != want {
			t.Errorf("department %d: got %v, want %v", dept, !want, want)
		}
	}
	// A grant to department 3 reaches a new employee placed in a department
	// below it (acceptance U02), and nobody outside.
	if !slices.Contains(AncestorsOf([]string{"/1/3/12/40/"}), 3) || slices.Contains(AncestorsOf([]string{"/1/5/"}), 3) {
		t.Fatal("membership below a department")
	}
}
