// Package session provides server-side session lifecycle management backed by
// opaque JWT cookies and a caller-supplied persistence implementation.
//
// Callers and edge proxies remain responsible for response caching headers
// (such as Cache-Control: no-store on session-issuing/authenticated responses)
// and CSRF protection (such as Origin/Sec-Fetch-Site or synchronizer-token
// checks on state-changing endpoints).
package session
