package recorddb

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bluenviron/mediamtx/internal/logger"
)

// RecordDB persists recording segment metadata to a PostgreSQL database.
// It connects on Initialize and inserts/updates rows via OnSegmentCreate and
// OnSegmentComplete, which are meant to be called from the recorder callbacks.
type RecordDB struct {
	// Driver is the database driver name. Currently only "postgres" is supported.
	Driver string
	// DSN is the data source name (connection string) for the database.
	// Accepted formats:
	//   postgres://user:pass@host:port/dbname?sslmode=disable
	//   host=localhost port=5432 user=foo password=bar dbname=baz
	DSN    string
	Parent logger.Writer

	mu   sync.Mutex
	conn *pgConn
}

// Initialize opens the database connection and creates the recording_segments
// table if it does not already exist.
func (r *RecordDB) Initialize() error {
	if r.Driver != "postgres" {
		return fmt.Errorf("unsupported record DB driver %q: only \"postgres\" is supported", r.Driver)
	}

	conn, err := pgConnect(r.DSN)
	if err != nil {
		return fmt.Errorf("record DB: %w", err)
	}

	err = conn.exec(`CREATE TABLE IF NOT EXISTS recording_segments (
		id               BIGSERIAL    PRIMARY KEY,
		stream_name      TEXT         NOT NULL,
		file_name        TEXT         NOT NULL,
		file_path        TEXT         NOT NULL,
		created_at       TIMESTAMPTZ  NOT NULL,
		completed_at     TIMESTAMPTZ,
		file_size        BIGINT,
		duration_seconds DOUBLE PRECISION
	)`)
	if err != nil {
		conn.close()
		return fmt.Errorf("record DB: create table: %w", err)
	}

	r.mu.Lock()
	r.conn = conn
	r.mu.Unlock()

	r.Parent.Log(logger.Info, "record DB: connected to %s", r.Driver)
	return nil
}

// Close closes the database connection.
func (r *RecordDB) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.conn != nil {
		r.conn.close()
		r.conn = nil
	}
}

// OnSegmentCreate inserts a new row for a recording segment that has just started.
// streamName is the MediaMTX path name; segmentPath is the absolute path to the
// segment file; createdAt is the time the segment began.
func (r *RecordDB) OnSegmentCreate(streamName, segmentPath string, createdAt time.Time) {
	r.mu.Lock()
	conn := r.conn
	r.mu.Unlock()

	if conn == nil {
		return
	}

	q := fmt.Sprintf(
		"INSERT INTO recording_segments (stream_name, file_name, file_path, created_at)"+
			" VALUES ('%s', '%s', '%s', '%s')",
		pgQuote(streamName),
		pgQuote(filepath.Base(segmentPath)),
		pgQuote(segmentPath),
		createdAt.UTC().Format(time.RFC3339Nano),
	)

	if err := conn.exec(q); err != nil {
		r.Parent.Log(logger.Warn, "record DB: insert segment: %v", err)
		r.reconnect()
	}
}

// OnSegmentComplete updates the row for a completed recording segment with its
// end time, file size (bytes) and duration.
func (r *RecordDB) OnSegmentComplete(streamName, segmentPath string, duration time.Duration) {
	r.mu.Lock()
	conn := r.conn
	r.mu.Unlock()

	if conn == nil {
		return
	}

	var fileSize int64
	if fi, err := os.Stat(segmentPath); err == nil {
		fileSize = fi.Size()
	}

	q := fmt.Sprintf(
		"UPDATE recording_segments"+
			" SET completed_at = '%s', file_size = %s, duration_seconds = %s"+
			" WHERE file_path = '%s' AND stream_name = '%s'",
		time.Now().UTC().Format(time.RFC3339Nano),
		strconv.FormatInt(fileSize, 10),
		strconv.FormatFloat(duration.Seconds(), 'f', -1, 64),
		pgQuote(segmentPath),
		pgQuote(streamName),
	)

	if err := conn.exec(q); err != nil {
		r.Parent.Log(logger.Warn, "record DB: update segment: %v", err)
		r.reconnect()
	}
}

// reconnect closes the current (broken) connection and attempts to establish a
// new one. Errors during reconnect are logged and the db field is set to nil
// until the next successful connection attempt.
func (r *RecordDB) reconnect() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.conn != nil {
		r.conn.close()
		r.conn = nil
	}

	conn, err := pgConnect(r.DSN)
	if err != nil {
		r.Parent.Log(logger.Warn, "record DB: reconnect failed: %v", err)
		return
	}
	r.conn = conn
	r.Parent.Log(logger.Info, "record DB: reconnected")
}

// pgQuote escapes single quotes in s so it can be safely embedded in a
// PostgreSQL string literal.
func pgQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
