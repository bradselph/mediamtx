// Package recorddb saves recording segment metadata to a PostgreSQL database.
// It implements a minimal subset of the PostgreSQL wire protocol (v3) so that
// no external driver dependency is required.
package recorddb

import (
	"crypto/md5" //nolint:gosec
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// pgConn holds a single TCP connection to a PostgreSQL server.
type pgConn struct {
	conn net.Conn
}

// parseDSN parses a PostgreSQL connection string into a parameter map.
// It accepts two formats:
//
//	postgres://user:pass@host:port/dbname?sslmode=disable
//	host=localhost port=5432 user=foo password=bar dbname=baz sslmode=disable
func parseDSN(dsn string) (map[string]string, error) {
	params := map[string]string{
		"host":    "localhost",
		"port":    "5432",
		"sslmode": "disable",
	}

	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		s := strings.TrimPrefix(dsn, "postgres://")
		s = strings.TrimPrefix(s, "postgresql://")

		// Strip query parameters
		if idx := strings.IndexByte(s, '?'); idx >= 0 {
			query := s[idx+1:]
			s = s[:idx]
			for _, part := range strings.Split(query, "&") {
				kv := strings.SplitN(part, "=", 2)
				if len(kv) == 2 {
					params[kv[0]] = kv[1]
				}
			}
		}

		// Separate userinfo from hostinfo
		if atIdx := strings.LastIndex(s, "@"); atIdx >= 0 {
			userPass := s[:atIdx]
			s = s[atIdx+1:]
			if ci := strings.IndexByte(userPass, ':'); ci >= 0 {
				params["user"] = userPass[:ci]
				params["password"] = userPass[ci+1:]
			} else {
				params["user"] = userPass
			}
		}

		// host:port/dbname
		if si := strings.IndexByte(s, '/'); si >= 0 {
			params["dbname"] = s[si+1:]
			s = s[:si]
		}
		if ci := strings.LastIndex(s, ":"); ci >= 0 {
			params["host"] = s[:ci]
			params["port"] = s[ci+1:]
		} else if s != "" {
			params["host"] = s
		}
	} else {
		// key=value format
		remaining := strings.TrimSpace(dsn)
		for len(remaining) > 0 {
			eqIdx := strings.IndexByte(remaining, '=')
			if eqIdx < 0 {
				break
			}
			key := strings.TrimSpace(remaining[:eqIdx])
			remaining = remaining[eqIdx+1:]

			var value string
			if len(remaining) > 0 && remaining[0] == '\'' {
				end := strings.IndexByte(remaining[1:], '\'')
				if end < 0 {
					return nil, fmt.Errorf("unterminated quoted value for key %s", key)
				}
				value = remaining[1 : end+1]
				remaining = strings.TrimSpace(remaining[end+2:])
			} else {
				si := strings.IndexAny(remaining, " \t\n\r")
				if si < 0 {
					value = remaining
					remaining = ""
				} else {
					value = remaining[:si]
					remaining = strings.TrimSpace(remaining[si:])
				}
			}
			params[key] = value
		}
	}

	return params, nil
}

// pgConnect establishes a new connection to the PostgreSQL server described by dsn.
func pgConnect(dsn string) (*pgConn, error) {
	params, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}

	host := params["host"]
	port := params["port"]
	user := params["user"]
	password := params["password"]
	dbname := params["dbname"]

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}

	pg := &pgConn{conn: conn}

	// Startup message
	if err := pg.writeStartup(user, dbname); err != nil {
		conn.Close()
		return nil, err
	}

	// Auth loop
	for {
		msgType, body, err := pg.readMessage()
		if err != nil {
			conn.Close()
			return nil, err
		}

		switch msgType {
		case 'R': // Authentication
			if len(body) < 4 {
				conn.Close()
				return nil, fmt.Errorf("malformed auth message")
			}
			authType := int32(binary.BigEndian.Uint32(body[:4]))
			switch authType {
			case 0: // AuthenticationOk – wait for ReadyForQuery
			case 3: // AuthenticationCleartextPassword
				if err := pg.writePassword(password); err != nil {
					conn.Close()
					return nil, err
				}
			case 5: // AuthenticationMD5Password
				if len(body) < 8 {
					conn.Close()
					return nil, fmt.Errorf("malformed MD5 auth message")
				}
				salt := body[4:8]
				if err := pg.writePassword(md5Password(user, password, salt)); err != nil {
					conn.Close()
					return nil, err
				}
			default:
				conn.Close()
				return nil, fmt.Errorf("unsupported authentication type: %d", authType)
			}

		case 'S': // ParameterStatus – ignore
		case 'K': // BackendKeyData – ignore
		case 'Z': // ReadyForQuery
			return pg, nil
		case 'E': // ErrorResponse
			conn.Close()
			return nil, fmt.Errorf("server: %s", errorMessage(body))
		default:
			// Ignore unknown messages during startup
		}
	}
}

func (pg *pgConn) close() {
	// Terminate message: 'X' + length 4
	pg.conn.Write([]byte{'X', 0, 0, 0, 4}) //nolint:errcheck
	pg.conn.Close()
}

// exec executes a SQL statement using the simple query protocol and returns any error.
func (pg *pgConn) exec(query string) error {
	qb := []byte(query + "\x00")
	msg := make([]byte, 5+len(qb))
	msg[0] = 'Q'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(qb)))
	copy(msg[5:], qb)

	pg.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	if _, err := pg.conn.Write(msg); err != nil {
		return err
	}

	for {
		msgType, body, err := pg.readMessage()
		if err != nil {
			return err
		}
		switch msgType {
		case 'Z': // ReadyForQuery
			return nil
		case 'E': // ErrorResponse
			return fmt.Errorf("query error: %s", errorMessage(body))
		case 'C', 'T', 'D', 'I', 'N', 'S': // expected non-error responses
		}
	}
}

func (pg *pgConn) readMessage() (byte, []byte, error) {
	pg.conn.SetReadDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck

	header := make([]byte, 5)
	if _, err := readFull(pg.conn, header); err != nil {
		return 0, nil, err
	}

	msgType := header[0]
	length := int(binary.BigEndian.Uint32(header[1:5]))
	if length < 4 {
		return 0, nil, fmt.Errorf("invalid message length %d", length)
	}

	body := make([]byte, length-4)
	if len(body) > 0 {
		if _, err := readFull(pg.conn, body); err != nil {
			return 0, nil, err
		}
	}

	return msgType, body, nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (pg *pgConn) writeStartup(user, dbname string) error {
	params := "user\x00" + user + "\x00" +
		"database\x00" + dbname + "\x00" +
		"application_name\x00mediamtx\x00" +
		"\x00"
	length := 4 + 4 + len(params)
	msg := make([]byte, length)
	binary.BigEndian.PutUint32(msg[0:4], uint32(length))
	// Protocol version 3.0
	msg[4], msg[5], msg[6], msg[7] = 0, 3, 0, 0
	copy(msg[8:], params)

	pg.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	_, err := pg.conn.Write(msg)
	return err
}

func (pg *pgConn) writePassword(pw string) error {
	pwb := []byte(pw + "\x00")
	msg := make([]byte, 5+len(pwb))
	msg[0] = 'p'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(pwb)))
	copy(msg[5:], pwb)

	pg.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	_, err := pg.conn.Write(msg)
	return err
}

func md5Password(user, password string, salt []byte) string {
	// md5( md5(password+user) + salt )
	inner := md5.Sum([]byte(password + user)) //nolint:gosec
	innerHex := fmt.Sprintf("%x", inner)
	h := md5.New() //nolint:gosec
	h.Write([]byte(innerHex))
	h.Write(salt)
	return "md5" + fmt.Sprintf("%x", h.Sum(nil))
}

func errorMessage(body []byte) string {
	var parts []string
	i := 0
	for i < len(body) {
		ft := body[i]
		if ft == 0 {
			break
		}
		i++
		end := i
		for end < len(body) && body[end] != 0 {
			end++
		}
		val := string(body[i:end])
		i = end + 1
		// M=Message, D=Detail
		if ft == 'M' || ft == 'D' {
			parts = append(parts, val)
		}
	}
	return strings.Join(parts, ": ")
}
