package shape_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/autobutler-org/fob/internal/shape"
)

// FuzzDecode checks that an uploaded shape that is accepted is valid, and is
// the same when it is sent again.
func FuzzDecode(f *testing.F) {
	for _, text := range []string{
		"", "null", "{}", "[]", `{"environments":{"dev":{}}}`, `{"environments":{"dev":{}}} {}`, `{"environments":{"dev":{}},"unknown":1}`,
		`{"environments":{"dev":{},"prod":{"protected":true}},"secrets":{"db":{"about":"x","owner":"y","rotate":"30d","fields":{"url":"url","key":"pem"},"not_applicable":{"dev":"none"}},"new":{"renamed_from":"old","generate":"random"},"play":{"expiry":"required","required":false}}}`,
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := shape.Decode(raw)
		if err != nil {
			return
		}
		if problems := s.Problems(); len(problems) > 0 {
			t.Errorf("accepted a shape with %v", problems)
		}
		sent, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := shape.Decode(sent); err != nil || !reflect.DeepEqual(again, s) {
			t.Errorf("sent again it is %+v, %v, want %+v", again, err, s)
		}
	})
}
