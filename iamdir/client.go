package iamdir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	iam "github.com/nixuw/iam-go-sdk"
)

// ErrNotFound reports that the directory has no such account: it never
// existed, it was deleted, or it is a platform account, which the enterprise
// directory does not contain.
var ErrNotFound = errors.New("iamdir: not found in the directory")

// APIError is a refusal of the Directory API other than "not found".
type APIError struct {
	// Status is the HTTP status of the response.
	Status int
	// Code is the error code of the Directory API, e.g. INVALID_PARAMETER,
	// INVALID_CURSOR or RATE_LIMITED; empty when the response carried none.
	Code string
	// Message is the description IAM gave. It is meant for logs.
	Message string
	// RequestID identifies the request in the logs of IAM.
	RequestID string
}

// Error describes the refusal.
func (e *APIError) Error() string {
	msg := "iamdir: the directory answered " + strconv.Itoa(e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.RequestID != "" {
		msg += " (request " + e.RequestID + ")"
	}
	return msg
}

// ClientConfig configures a Client.
type ClientConfig struct {
	// Caller obtains the system tokens. Required. The application of the
	// Caller needs a system grant on the directory service; see the Scope
	// constants.
	Caller *iam.Caller
	// BaseURL is the address of IAM without a path, normally the issuer.
	// The client appends /api/directory/v1. Required.
	BaseURL string
	// Resource is the resource identifier of the directory service, as the
	// IAM console shows it (for example "urn:iam:app:directory"). Required:
	// the SDK never guesses a resource identifier.
	Resource string
	// Scopes are the permission codes to request. Empty asks IAM for every
	// permission of the grant, which is what a mirror wants.
	Scopes []string
	// HTTPClient carries the requests: its Transport, with the token added
	// by the Caller, and its Timeout. Optional.
	HTTPClient *http.Client
	// PageSize is the number of accounts asked for per page. 0 leaves it to
	// IAM (100); IAM refuses a value above its own maximum.
	PageSize int
	// Timeout limits one request when HTTPClient sets no timeout of its own.
	// The default is 30 seconds.
	Timeout time.Duration
}

// Client reads the Directory API of IAM. It is safe for concurrent use.
type Client struct {
	base     string
	http     *http.Client
	pageSize int
	// sleep waits between the attempts of a rate-limited request.
	sleep func(context.Context, time.Duration) error
}

const (
	apiPath        = "/api/directory/v1"
	defaultTimeout = 30 * time.Second
	// A rate-limited request is repeated this many times, after the wait
	// IAM asks for, capped at maxRetryWait.
	maxRetries   = 3
	maxRetryWait = 30 * time.Second
	// maxBody bounds one response; a page of the directory is far smaller.
	maxBody = 32 << 20
	// maxPages bounds one listing, against a cursor that never ends.
	maxPages = 100000
)

// NewClient returns a client for the Directory API. It contacts nobody; a
// configuration that cannot work is reported as an *iam.ConfigError.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Caller == nil {
		return nil, &iam.ConfigError{Field: "ClientConfig.Caller", Reason: "is required: the Caller that obtains the system tokens"}
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" {
		return nil, &iam.ConfigError{Field: "ClientConfig.BaseURL", Reason: "must be the absolute http(s) address of IAM"}
	}
	if cfg.Resource == "" || strings.ContainsAny(cfg.Resource, " \t\r\n") {
		return nil, &iam.ConfigError{Field: "ClientConfig.Resource", Reason: "is required: the resource identifier of the directory service"}
	}
	for _, s := range cfg.Scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, &iam.ConfigError{Field: "ClientConfig.Scopes", Reason: "a permission code must not be empty or contain spaces"}
		}
	}
	if cfg.PageSize < 0 {
		return nil, &iam.ConfigError{Field: "ClientConfig.PageSize", Reason: "must not be negative"}
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/") + apiPath
	hc := &http.Client{Timeout: cfg.Timeout}
	var transport http.RoundTripper
	if cfg.HTTPClient != nil {
		*hc = *cfg.HTTPClient
		transport = cfg.HTTPClient.Transport
	}
	if hc.Timeout <= 0 {
		hc.Timeout = cfg.Timeout
	}
	if hc.Timeout <= 0 {
		hc.Timeout = defaultTimeout
	}
	hc.Transport = cfg.Caller.Transport(iam.Target{Resource: cfg.Resource, Scopes: cfg.Scopes, BaseURL: base}, transport)
	return &Client{base: base, http: hc, pageSize: cfg.PageSize, sleep: sleepContext}, nil
}

// Tenants returns the tenants changed at or after since, oldest change
// first; the zero time returns all of them. Disabled tenants are included:
// their status says so.
func (c *Client) Tenants(ctx context.Context, since time.Time) ([]Tenant, error) {
	q := url.Values{}
	setTime(q, "updated_since", since)
	var out []Tenant
	err := list(ctx, c, "/tenants", q, func(page []Tenant) error {
		out = append(out, page...)
		return nil
	})
	return out, err
}

// DepartmentQuery selects departments.
type DepartmentQuery struct {
	// TenantID restricts the result to one tenant; 0 means all tenants.
	TenantID int64
	// UpdatedSince restricts the result to departments changed at or after
	// this moment; the zero time means no restriction.
	UpdatedSince time.Time
	// Status restricts the result to one status (StatusActive or
	// StatusDisabled); empty means any.
	Status string
	// IncludeDeleted adds the tombstones of deleted departments.
	IncludeDeleted bool
}

// Departments returns the departments q selects, oldest change first.
func (c *Client) Departments(ctx context.Context, q DepartmentQuery) ([]Department, error) {
	v := url.Values{}
	if q.TenantID != 0 {
		v.Set("tenant_id", strconv.FormatInt(q.TenantID, 10))
	}
	setTime(v, "updated_since", q.UpdatedSince)
	if q.Status != "" {
		v.Set("status", q.Status)
	}
	if q.IncludeDeleted {
		v.Set("include_deleted", "true")
	}
	var out []Department
	err := list(ctx, c, "/departments", v, func(page []Department) error {
		out = append(out, page...)
		return nil
	})
	return out, err
}

// UserQuery selects accounts.
type UserQuery struct {
	// TenantID restricts the result to one tenant; 0 means all tenants.
	TenantID int64
	// UpdatedSince restricts the result to accounts changed at or after this
	// moment; the zero time means no restriction.
	UpdatedSince time.Time
	// AdminsOnly restricts the result to tenant administrators.
	AdminsOnly bool
	// Status restricts the result to these statuses; empty means any.
	Status []string
	// IncludeDeleted adds the tombstones of deleted accounts.
	IncludeDeleted bool
	// DepartmentID restricts the result to the direct members of one
	// department; 0 means no restriction.
	DepartmentID int64
	// Limit is the page size of this listing; 0 means ClientConfig.PageSize.
	Limit int
}

// Users calls each with every page of the accounts q selects, oldest change
// first, following the cursor to the end. An error of each ends the listing
// and is returned unchanged. A listing that fails midway has delivered some
// pages already: a caller that needs all or nothing collects the pages and
// uses them only when Users returns nil.
func (c *Client) Users(ctx context.Context, q UserQuery, each func([]User) error) error {
	if each == nil {
		return errors.New("iamdir: Users needs a function to deliver the pages to")
	}
	v := url.Values{}
	if q.TenantID != 0 {
		v.Set("tenant_id", strconv.FormatInt(q.TenantID, 10))
	}
	setTime(v, "updated_since", q.UpdatedSince)
	if q.AdminsOnly {
		v.Set("admins_only", "true")
	}
	if len(q.Status) > 0 {
		v.Set("status", strings.Join(q.Status, ","))
	}
	if q.IncludeDeleted {
		v.Set("include_deleted", "true")
	}
	if q.DepartmentID != 0 {
		v.Set("department_id", strconv.FormatInt(q.DepartmentID, 10))
	}
	limit := q.Limit
	if limit <= 0 {
		limit = c.pageSize
	}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	return list(ctx, c, "/users", v, each)
}

// User returns one account by its IAM account ID (the sub claim). A deleted
// account is returned as a tombstone: Deleted() is true and DeletedAt is
// set. An account that does not exist, and a platform account, is
// ErrNotFound.
func (c *Client) User(ctx context.Context, id string) (*User, error) {
	if id == "" || strings.ContainsAny(id, "/?#\\ \t\r\n") || id == "." || id == ".." {
		return nil, ErrNotFound
	}
	var body struct {
		Data *User `json:"data"`
	}
	if err := c.get(ctx, c.base+"/users/"+url.PathEscape(id), &body); err != nil {
		return nil, err
	}
	if body.Data == nil || body.Data.ID != id {
		return nil, errors.New("iamdir: the directory answered without the account that was asked for")
	}
	return body.Data, nil
}

// list reads every page of one collection.
func list[T any](ctx context.Context, c *Client, path string, q url.Values, each func([]T) error) error {
	cursor := ""
	for pages := 0; ; pages++ {
		if pages >= maxPages {
			return errors.New("iamdir: the directory listing does not end")
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		target := c.base + path
		if enc := q.Encode(); enc != "" {
			target += "?" + enc
		}
		var body struct {
			Data []T `json:"data"`
			Page struct {
				NextCursor string `json:"next_cursor"`
			} `json:"page"`
		}
		if err := c.get(ctx, target, &body); err != nil {
			return err
		}
		if len(body.Data) > 0 {
			if err := each(body.Data); err != nil {
				return err
			}
		}
		if body.Page.NextCursor == "" {
			return nil
		}
		if body.Page.NextCursor == cursor {
			return errors.New("iamdir: the directory returned the same cursor twice")
		}
		cursor = body.Page.NextCursor
	}
}

// get performs one GET and decodes the answer into out. A rate-limited
// request is repeated after the wait IAM asks for.
func (c *Client) get(ctx context.Context, target string, out any) error {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return fmt.Errorf("iamdir: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		res, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// A *url.Error names the URL; the query may hold a cursor, so
			// only the cause is passed on.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return fmt.Errorf("iamdir: the directory request failed: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		res.Body.Close()
		if err != nil {
			return fmt.Errorf("iamdir: reading the directory response: %w", err)
		}
		if len(raw) > maxBody {
			return errors.New("iamdir: the directory response is too large")
		}
		if res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("iamdir: the directory response is not the expected JSON: %w", err)
			}
			return nil
		}
		apiErr := &APIError{Status: res.StatusCode}
		var envelope struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal(raw, &envelope) == nil {
			apiErr.Code, apiErr.Message, apiErr.RequestID = envelope.Error.Code, envelope.Error.Message, envelope.RequestID
		}
		switch {
		case res.StatusCode == http.StatusNotFound:
			return ErrNotFound
		case res.StatusCode == http.StatusTooManyRequests && attempt < maxRetries:
			if err := c.sleep(ctx, retryAfter(res.Header.Get("Retry-After"), attempt)); err != nil {
				return err
			}
			continue
		}
		return apiErr
	}
}

// retryAfter is how long to wait before repeating a rate-limited request.
func retryAfter(header string, attempt int) time.Duration {
	wait := time.Duration(attempt+1) * time.Second
	if n, err := strconv.Atoi(strings.TrimSpace(header)); err == nil && n >= 0 {
		wait = time.Duration(n) * time.Second
	}
	if wait > maxRetryWait {
		wait = maxRetryWait
	}
	return wait
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// setTime adds a moment in the format of the Directory API: RFC 3339, UTC,
// microseconds.
func setTime(q url.Values, name string, t time.Time) {
	if !t.IsZero() {
		q.Set(name, t.UTC().Format(timeFormat))
	}
}

const timeFormat = "2006-01-02T15:04:05.000000Z"
