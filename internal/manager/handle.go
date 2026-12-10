package manager

import (
	"fmt"
	"sort"
)

// Request is one management command. Which fields are used depends on Cmd.
type Request struct {
	Cmd   string   `json:"cmd"`             // list, allow, deny, log, status
	Names []string `json:"names,omitempty"` // allow, deny
	Limit int      `json:"limit,omitempty"` // log
}

// Response is the result of a Request. OK is false when Error is set.
type Response struct {
	OK      bool     `json:"ok"`
	Error   string   `json:"error,omitempty"`
	Entries []Entry  `json:"entries,omitempty"`
	Changed []string `json:"changed,omitempty"`
	Events  []Event  `json:"events,omitempty"`
	Status  *Status  `json:"status,omitempty"`
}

// maxNamesPerRequest bounds one allow/deny request.
const maxNamesPerRequest = 200

func okResponse() Response { return Response{OK: true} }

func errorResponse(format string, args ...any) Response {
	return Response{Error: fmt.Sprintf(format, args...)}
}

// Handle executes a management command. via records the channel a decision
// came through. With readOnly set, commands that change decisions are
// refused.
func (m *Manager) Handle(req Request, via string, readOnly bool) Response {
	switch req.Cmd {
	case "list":
		entries, err := m.List()
		if err != nil {
			return errorResponse("%v", err)
		}
		return Response{OK: true, Entries: entries}

	case "allow", "deny":
		if readOnly {
			return errorResponse("此接口只读：可见性只能在守护进程的终端上修改")
		}
		if n := len(req.Names); n == 0 || n > maxNamesPerRequest {
			return errorResponse("一次需要 1 到 %d 个条目名", maxNamesPerRequest)
		}
		for _, name := range req.Names {
			if err := checkName(name); err != nil {
				return errorResponse("%v", err)
			}
		}
		names := dedupe(req.Names)
		var err error
		if req.Cmd == "allow" {
			err = m.Allow(names, via)
		} else {
			err = m.Deny(names, via)
		}
		if err != nil {
			return errorResponse("%v", err)
		}
		return Response{OK: true, Changed: names}

	case "log":
		return Response{OK: true, Events: m.Log(req.Limit)}

	case "status":
		st, err := m.Status()
		if err != nil {
			return errorResponse("%v", err)
		}
		return Response{OK: true, Status: &st}
	}
	return errorResponse("未知命令 %q", req.Cmd)
}

func dedupe(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := names[:0:0]
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
