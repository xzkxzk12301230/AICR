package handlers

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
)

const ldapTimeout = 10 * time.Second

func authenticateLDAP(identifier, password string) bool {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || strings.TrimSpace(password) == "" || strings.TrimSpace(config.Config.LDAPServer) == "" {
		return false
	}

	conn, _, err := dialLDAP()
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ldapTimeout))

	msgID := 1
	if config.Config.LDAPBindDN != "" {
		if err := ldapBind(conn, msgID, config.Config.LDAPBindDN, config.Config.LDAPBindPass); err != nil {
			return false
		}
		msgID++

		userDN, err := ldapSearchUserDN(conn, msgID, identifier)
		if err != nil || userDN == "" {
			return false
		}
		msgID++
		return ldapBind(conn, msgID, userDN, password) == nil
	}

	if err := ldapBind(conn, msgID, identifier, password); err == nil {
		return true
	}

	return false
}

func dialLDAP() (net.Conn, string, error) {
	server := strings.TrimSpace(config.Config.LDAPServer)
	useTLS := config.Config.LDAPUseTLS
	host := server
	port := config.Config.LDAPPort

	if parsed, err := url.Parse(server); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		host = parsed.Hostname()
		if parsed.Port() != "" {
			if parsedPort, convErr := parsePort(parsed.Port()); convErr == nil {
				port = parsedPort
			}
		} else if parsed.Scheme == "ldaps" && port == 389 {
			port = 636
		}
		useTLS = useTLS || parsed.Scheme == "ldaps"
	} else if splitHost, splitPort, err := net.SplitHostPort(server); err == nil {
		host = splitHost
		if parsedPort, convErr := parsePort(splitPort); convErr == nil {
			port = parsedPort
		}
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	if useTLS {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}, "tcp", addr, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		return conn, host, err
	}
	conn, err := net.DialTimeout("tcp", addr, ldapTimeout)
	return conn, host, err
}

func parsePort(value string) (int, error) {
	var port int
	_, err := fmt.Sscanf(value, "%d", &port)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid port")
	}
	return port, nil
}

func ldapBind(conn net.Conn, msgID int, bindDN, password string) error {
	body := bytes.Join([][]byte{
		berInteger(3),
		berOctetString(bindDN),
		berTLV(0x80, []byte(password)),
	}, nil)
	message := ldapMessage(msgID, berTLV(0x60, body))
	if _, err := conn.Write(message); err != nil {
		return err
	}

	respID, tag, content, err := ldapReadMessage(conn)
	if err != nil {
		return err
	}
	if respID != msgID || tag != 0x61 {
		return fmt.Errorf("unexpected LDAP bind response")
	}
	if code := ldapResultCode(content); code != 0 {
		return fmt.Errorf("LDAP bind failed: %d", code)
	}
	return nil
}

func ldapSearchUserDN(conn net.Conn, msgID int, identifier string) (string, error) {
	if strings.TrimSpace(config.Config.LDAPBaseDN) == "" {
		return "", fmt.Errorf("LDAP base DN is required for service bind search")
	}

	body := bytes.Join([][]byte{
		berOctetString(config.Config.LDAPBaseDN),
		berEnumerated(2),
		berEnumerated(0),
		berInteger(2),
		berInteger(10),
		berBoolean(false),
		ldapUserFilter(identifier),
		berSequence(nil),
	}, nil)
	message := ldapMessage(msgID, berTLV(0x63, body))
	if _, err := conn.Write(message); err != nil {
		return "", err
	}

	var foundDN string
	for {
		respID, tag, content, err := ldapReadMessage(conn)
		if err != nil {
			return "", err
		}
		if respID != msgID {
			continue
		}

		switch tag {
		case 0x64:
			if dn := ldapSearchEntryDN(content); dn != "" && foundDN == "" {
				foundDN = dn
			}
		case 0x65:
			code := ldapResultCode(content)
			if foundDN != "" && (code == 0 || code == 4) {
				return foundDN, nil
			}
			if code != 0 {
				return "", fmt.Errorf("LDAP search failed: %d", code)
			}
			return foundDN, nil
		default:
			continue
		}
	}
}

func ldapUserFilter(identifier string) []byte {
	id := strings.TrimSpace(identifier)
	account := id
	if at := strings.Index(id, "@"); at > 0 {
		account = id[:at]
	}
	filters := bytes.Join([][]byte{
		ldapEqualityFilter("mail", id),
		ldapEqualityFilter("userPrincipalName", id),
		ldapEqualityFilter("uid", account),
		ldapEqualityFilter("sAMAccountName", account),
		ldapEqualityFilter("cn", account),
	}, nil)
	return berTLV(0xa1, filters)
}

func ldapEqualityFilter(attribute, value string) []byte {
	return berTLV(0xa3, bytes.Join([][]byte{
		berOctetString(attribute),
		berOctetString(value),
	}, nil))
}

func ldapMessage(msgID int, protocolOp []byte) []byte {
	return berSequence(bytes.Join([][]byte{berInteger(msgID), protocolOp}, nil))
}

func ldapReadMessage(reader io.Reader) (int, byte, []byte, error) {
	tag, content, err := berReadTLV(reader)
	if err != nil {
		return 0, 0, nil, err
	}
	if tag != 0x30 {
		return 0, 0, nil, fmt.Errorf("invalid LDAP message tag")
	}

	offset := 0
	msgTag, msgIDRaw, next, err := berParseTLV(content, offset)
	if err != nil || msgTag != 0x02 {
		return 0, 0, nil, fmt.Errorf("invalid LDAP message id")
	}
	offset = next
	msgID := berParseInt(msgIDRaw)

	opTag, opContent, _, err := berParseTLV(content, offset)
	if err != nil {
		return 0, 0, nil, err
	}
	return msgID, opTag, opContent, nil
}

func ldapResultCode(content []byte) int {
	tag, raw, _, err := berParseTLV(content, 0)
	if err != nil || tag != 0x0a {
		return -1
	}
	return berParseInt(raw)
}

func ldapSearchEntryDN(content []byte) string {
	tag, raw, _, err := berParseTLV(content, 0)
	if err != nil || tag != 0x04 {
		return ""
	}
	return string(raw)
}

func berReadTLV(reader io.Reader) (byte, []byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, nil, err
	}
	length, err := berReadLength(reader, header[1])
	if err != nil {
		return 0, nil, err
	}
	content := make([]byte, length)
	if _, err := io.ReadFull(reader, content); err != nil {
		return 0, nil, err
	}
	return header[0], content, nil
}

func berReadLength(reader io.Reader, first byte) (int, error) {
	if first&0x80 == 0 {
		return int(first), nil
	}
	count := int(first & 0x7f)
	if count == 0 || count > 4 {
		return 0, fmt.Errorf("unsupported BER length")
	}
	raw := make([]byte, count)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return 0, err
	}
	length := 0
	for _, b := range raw {
		length = (length << 8) | int(b)
	}
	return length, nil
}

func berParseTLV(data []byte, offset int) (byte, []byte, int, error) {
	if offset+2 > len(data) {
		return 0, nil, offset, fmt.Errorf("truncated BER value")
	}
	tag := data[offset]
	lengthByte := data[offset+1]
	offset += 2

	length := 0
	if lengthByte&0x80 == 0 {
		length = int(lengthByte)
	} else {
		count := int(lengthByte & 0x7f)
		if count == 0 || count > 4 || offset+count > len(data) {
			return 0, nil, offset, fmt.Errorf("invalid BER length")
		}
		for i := 0; i < count; i++ {
			length = (length << 8) | int(data[offset+i])
		}
		offset += count
	}

	end := offset + length
	if end > len(data) {
		return 0, nil, offset, fmt.Errorf("truncated BER content")
	}
	return tag, data[offset:end], end, nil
}

func berTLV(tag byte, content []byte) []byte {
	return append(append([]byte{tag}, berLength(len(content))...), content...)
}

func berSequence(content []byte) []byte {
	return berTLV(0x30, content)
}

func berInteger(value int) []byte {
	return berTLV(0x02, berIntBytes(value))
}

func berEnumerated(value int) []byte {
	return berTLV(0x0a, berIntBytes(value))
}

func berBoolean(value bool) []byte {
	if value {
		return berTLV(0x01, []byte{0xff})
	}
	return berTLV(0x01, []byte{0x00})
}

func berOctetString(value string) []byte {
	return berTLV(0x04, []byte(value))
}

func berLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var raw []byte
	for length > 0 {
		raw = append([]byte{byte(length & 0xff)}, raw...)
		length >>= 8
	}
	return append([]byte{0x80 | byte(len(raw))}, raw...)
}

func berIntBytes(value int) []byte {
	if value == 0 {
		return []byte{0x00}
	}
	var raw []byte
	for value > 0 {
		raw = append([]byte{byte(value & 0xff)}, raw...)
		value >>= 8
	}
	if raw[0]&0x80 != 0 {
		raw = append([]byte{0x00}, raw...)
	}
	return raw
}

func berParseInt(raw []byte) int {
	value := 0
	for _, b := range raw {
		value = (value << 8) | int(b)
	}
	return value
}
