package iamdir

import (
	"strconv"
	"strings"
)

// DeptPath returns the path of department id under the department whose
// path is parentPath; a root department has the parent path "":
//
//	DeptPath("", 1)     == "/1/"
//	DeptPath("/1/", 3)  == "/1/3/"
//
// It returns "" when id is not positive, when parentPath is not a
// well-formed path, or when id already occurs in it (a cycle).
func DeptPath(parentPath string, id int64) string {
	if id <= 0 {
		return ""
	}
	if parentPath == "" {
		return "/" + strconv.FormatInt(id, 10) + "/"
	}
	ids := PathIDs(parentPath)
	if ids == nil {
		return ""
	}
	for _, seen := range ids {
		if seen == id {
			return ""
		}
	}
	return parentPath + strconv.FormatInt(id, 10) + "/"
}

// PathIDs returns the IDs of a path from the root down: the department
// itself, which is the last element, and every department above it.
//
//	PathIDs("/1/3/12/") == []int64{1, 3, 12}
//
// It returns nil for anything that is not a well-formed path: a slash at
// both ends, positive decimal IDs without sign or leading zero in between,
// no ID twice.
func PathIDs(path string) []int64 {
	if len(path) < 3 || path[0] != '/' || path[len(path)-1] != '/' {
		return nil
	}
	parts := strings.Split(path[1:len(path)-1], "/")
	ids := make([]int64, 0, len(parts))
	for _, part := range parts {
		if part == "" || part[0] == '0' || len(part) > 19 {
			return nil
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return nil
			}
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil
		}
		for _, seen := range ids {
			if seen == id {
				return nil
			}
		}
		ids = append(ids, id)
	}
	return ids
}

// InSubtree reports whether the department with the given path is the
// department with ancestorPath or lies anywhere below it. It is false when
// either path is not well-formed; in particular an empty ancestorPath
// matches nothing.
func InSubtree(ancestorPath, path string) bool {
	if PathIDs(ancestorPath) == nil || PathIDs(path) == nil {
		return false
	}
	// Paths end with a slash, so "/1/" is a prefix of "/1/3/" but not of
	// "/12/".
	return strings.HasPrefix(path, ancestorPath)
}

// SubtreeLike returns the pattern for an SQL LIKE that selects, by its path
// column, the department with the given path and every department below it:
//
//	WHERE path LIKE ?        -- SubtreeLike("/1/3/") == "/1/3/%"
//
// The pattern is escaped for LIKE with the backslash as escape character
// (the default of MySQL). For a path that is not well-formed it returns a
// pattern that matches no path, never one that matches all of them.
func SubtreeLike(path string) string {
	if PathIDs(path) == nil {
		return noPathPattern
	}
	return likeEscaper.Replace(path) + "%"
}

// noPathPattern has no wildcard and is not a path, so it selects nothing
// from a path column.
const noPathPattern = "!"

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// AncestorsOf returns, without duplicates, the IDs of the departments whose
// paths are given and of every department above them: for the paths of the
// departments a person is a member of, these are all the departments the
// person counts for.
//
//	AncestorsOf([]string{"/1/3/12/", "/1/5/"}) == []int64{1, 3, 12, 5}
//
// "The person is in department D or below" is exactly "the ID of D is in
// AncestorsOf(the paths of the person's departments)". Paths that are not
// well-formed contribute nothing.
func AncestorsOf(deptPaths []string) []int64 {
	var out []int64
	seen := map[int64]bool{}
	for _, path := range deptPaths {
		for _, id := range PathIDs(path) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}
