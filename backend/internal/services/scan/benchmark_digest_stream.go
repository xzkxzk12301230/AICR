package scan

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// json.Encoder still marshals a complete value into an internal buffer. Walk
// repository containers ourselves and delegate scalar/custom encodings to
// encoding/json, keeping the existing canonical JSON bytes without retaining
// a second copy of the entire navigation graph.
func streamBenchmarkJSON(w io.Writer, value interface{}) error {
	buffer := benchmarkJSONWriterPool.Get().(*bufio.Writer)
	buffer.Reset(w)
	defer func() { buffer.Reset(io.Discard); benchmarkJSONWriterPool.Put(buffer) }()
	s := benchmarkJSONStream{writer: buffer, active: map[benchmarkJSONVisit]bool{}, stringSlices: map[benchmarkJSONVisit][]byte{}}
	if err := s.write(reflect.ValueOf(value)); err != nil {
		return err
	}
	return buffer.Flush()
}

type benchmarkJSONVisit struct {
	typeOf  reflect.Type
	pointer uintptr
	length  int
}

type benchmarkJSONField struct {
	index     int
	name      []byte
	omitEmpty bool
}

type benchmarkJSONFields struct {
	fields   []benchmarkJSONField
	fallback bool
}

var benchmarkJSONFieldCache sync.Map
var benchmarkJSONWriterPool = sync.Pool{New: func() interface{} { return bufio.NewWriterSize(io.Discard, 32*1024) }}
var benchmarkJSONMarshaler = reflect.TypeFor[json.Marshaler]()
var benchmarkJSONTextMarshaler = reflect.TypeFor[encoding.TextMarshaler]()

type benchmarkJSONStream struct {
	writer       *bufio.Writer
	active       map[benchmarkJSONVisit]bool
	stringSlices map[benchmarkJSONVisit][]byte
	sliceBytes   int
}

var errBenchmarkMemoLimit = fmt.Errorf("benchmark memo window exceeded")

type benchmarkMemoBuffer struct{ bytes.Buffer }

func (w *benchmarkMemoBuffer) Write(data []byte) (int, error) {
	if w.Len()+len(data) > 128*1024 {
		return 0, errBenchmarkMemoLimit
	}
	return w.Buffer.Write(data)
}

func (s *benchmarkJSONStream) literal(text string) error {
	_, err := s.writer.WriteString(text)
	return err
}

func (s *benchmarkJSONStream) leaf(value reflect.Value) error {
	raw, err := json.Marshal(value.Interface())
	if err != nil {
		return err
	}
	_, err = s.writer.Write(raw)
	return err
}

func (s *benchmarkJSONStream) write(value reflect.Value) error {
	if !value.IsValid() {
		return s.literal("null")
	}
	if value.Kind() == reflect.Interface {
		if value.IsNil() {
			return s.literal("null")
		}
		return s.write(value.Elem())
	}
	if value.Kind() == reflect.Map {
		key := value.Type().Key()
		if key.Kind() != reflect.String && !(key.Kind() >= reflect.Int && key.Kind() <= reflect.Uintptr) && !key.Implements(benchmarkJSONTextMarshaler) {
			return fmt.Errorf("unsupported benchmark JSON map key %s", key)
		}
	}
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return s.literal("null")
	}
	if value.Type().Implements(benchmarkJSONMarshaler) || value.Type().Implements(benchmarkJSONTextMarshaler) {
		return s.leaf(value)
	}
	if value.CanAddr() && (value.Addr().Type().Implements(benchmarkJSONMarshaler) || value.Addr().Type().Implements(benchmarkJSONTextMarshaler)) {
		return s.leaf(value.Addr())
	}
	if value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return s.literal("null")
		}
		visit := benchmarkJSONVisit{typeOf: value.Type(), pointer: value.Pointer()}
		if value.Kind() == reflect.Slice {
			visit.length = value.Len()
		}
		if s.active[visit] {
			return fmt.Errorf("cyclic benchmark JSON value of type %s", value.Type())
		}
		s.active[visit] = true
		defer delete(s.active, visit)
	}
	switch value.Kind() {
	case reflect.Pointer:
		return s.write(value.Elem())
	case reflect.Map:
		type member struct {
			name  string
			value reflect.Value
		}
		members := make([]member, 0, value.Len())
		iterator := value.MapRange()
		for iterator.Next() {
			name, err := benchmarkJSONMapKey(iterator.Key())
			if err != nil {
				return err
			}
			members = append(members, member{name, iterator.Value()})
		}
		sort.Slice(members, func(i, j int) bool { return members[i].name < members[j].name })
		if err := s.literal("{"); err != nil {
			return err
		}
		for i, member := range members {
			if i > 0 {
				if err := s.literal(","); err != nil {
					return err
				}
			}
			if err := s.leaf(reflect.ValueOf(member.name)); err != nil {
				return err
			}
			if err := s.literal(":"); err != nil {
				return err
			}
			if err := s.write(member.value); err != nil {
				return err
			}
		}
		return s.literal("}")
	case reflect.Slice, reflect.Array:
		// []byte has base64 encoding, while custom byte marshalers are arrays.
		if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 && !reflect.PointerTo(value.Type().Elem()).Implements(benchmarkJSONMarshaler) && !reflect.PointerTo(value.Type().Elem()).Implements(benchmarkJSONTextMarshaler) {
			return s.leaf(value)
		}
		// Interned Targets recur in many calls. Memoize only built-in []string
		// encodings with a fixed 4 MiB total/128 KiB item window. Hashing still
		// consumes every original JSON byte, while repeated leaf reflection and
		// allocation are avoided. Custom marshalers are never memoized.
		if value.Type() == reflect.TypeFor[[]string]() && value.Len() > 1 && s.stringSlices != nil {
			key := benchmarkJSONVisit{typeOf: value.Type(), pointer: value.Pointer(), length: value.Len()}
			if cached, seen := s.stringSlices[key]; seen {
				if cached != nil {
					_, err := s.writer.Write(cached)
					return err
				}
			} else if len(s.stringSlices) < 128 && s.sliceBytes < 4*1024*1024 {
				var encoded benchmarkMemoBuffer
				buffer := bufio.NewWriterSize(&encoded, 4096)
				leaf := benchmarkJSONStream{writer: buffer, active: map[benchmarkJSONVisit]bool{}}
				err := leaf.write(value)
				if err == nil {
					err = buffer.Flush()
				}
				if err == nil && s.sliceBytes+encoded.Len() <= 4*1024*1024 {
					raw := encoded.Bytes()
					s.stringSlices[key], s.sliceBytes = raw, s.sliceBytes+len(raw)
					_, err = s.writer.Write(raw)
					return err
				}
				if err != nil && err != errBenchmarkMemoLimit {
					return err
				}
				s.stringSlices[key] = nil
			}
		}
		if err := s.literal("["); err != nil {
			return err
		}
		for i := 0; i < value.Len(); i++ {
			if i > 0 {
				if err := s.literal(","); err != nil {
					return err
				}
			}
			if err := s.write(value.Index(i)); err != nil {
				return err
			}
		}
		return s.literal("]")
	case reflect.Struct:
		fields := benchmarkJSONStructFields(value.Type())
		if fields.fallback {
			return s.leaf(value)
		}
		if err := s.literal("{"); err != nil {
			return err
		}
		written := false
		for _, field := range fields.fields {
			item := value.Field(field.index)
			if field.omitEmpty && benchmarkJSONEmpty(item) {
				continue
			}
			if written {
				if err := s.literal(","); err != nil {
					return err
				}
			}
			written = true
			if _, err := s.writer.Write(field.name); err != nil {
				return err
			}
			if err := s.literal(":"); err != nil {
				return err
			}
			if err := s.write(item); err != nil {
				return err
			}
		}
		return s.literal("}")
	default:
		return s.leaf(value)
	}
}

func benchmarkJSONMapKey(key reflect.Value) (string, error) {
	if key.Kind() == reflect.String {
		return key.String(), nil
	}
	if key.Type().Implements(benchmarkJSONTextMarshaler) {
		if key.Kind() == reflect.Pointer && key.IsNil() {
			return "", nil
		}
		text, err := key.Interface().(encoding.TextMarshaler).MarshalText()
		return string(text), err
	}
	switch key.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(key.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(key.Uint(), 10), nil
	default:
		return "", fmt.Errorf("unsupported benchmark JSON map key %s", key.Type())
	}
}

func benchmarkJSONStructFields(typ reflect.Type) benchmarkJSONFields {
	if cached, ok := benchmarkJSONFieldCache.Load(typ); ok {
		return cached.(benchmarkJSONFields)
	}
	result := benchmarkJSONFields{}
	names := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		// Embedded field dominance, string tags and omitzero have their own
		// encoding/json rules. They are absent from navigation summaries; keep
		// exact compatibility for other small benchmark values via the encoder.
		if field.Anonymous {
			result.fallback = true
			break
		}
		if field.PkgPath != "" {
			continue
		}
		tag := field.Tag.Get("json")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		name := parts[0]
		if name == "" {
			name = field.Name
		}
		if names[name] {
			result.fallback = true
		}
		names[name] = true
		empty := false
		for _, option := range parts[1:] {
			if option == "omitempty" {
				empty = true
			}
			if option == "string" || option == "omitzero" {
				result.fallback = true
			}
		}
		// Invalid tag names are interpreted by encoding/json, not this walker.
		if !benchmarkJSONValidTagName(name) {
			result.fallback = true
		}
		encoded, _ := json.Marshal(name)
		result.fields = append(result.fields, benchmarkJSONField{index: i, name: encoded, omitEmpty: empty})
	}
	benchmarkJSONFieldCache.Store(typ, result)
	return result
}

func benchmarkJSONValidTagName(name string) bool {
	for _, char := range name {
		if strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", char) {
			continue
		}
		if !unicode.IsLetter(char) && !unicode.IsDigit(char) {
			return false
		}
	}
	return name != ""
}

func benchmarkJSONEmpty(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return value.Len() == 0
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr, reflect.Float32, reflect.Float64, reflect.Interface, reflect.Pointer:
		return value.IsZero()
	}
	return false
}
