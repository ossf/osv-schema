package checks

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func LoadTestData(filename string) *gjson.Result {
	content, err := os.ReadFile(filename)
	if err != nil {
		panic(err)
	}
	record := gjson.ParseBytes(content)
	return &record
}

func TestRangeHasIntroducedEvent(t *testing.T) {
	t.Parallel()

	type args struct {
		json *gjson.Result
	}
	tests := []struct {
		name         string
		args         args
		wantFindings []CheckError
	}{
		{
			name: "A compliant file",
			args: args{
				json: LoadTestData("../../testdata/CVE-2023-41045.json"),
			},
			wantFindings: nil,
		},
		{
			name: "A file without an introduced event",
			args: args{
				json: LoadTestData("../../testdata/nointroduced-CVE-2023-41045.json"),
			},
			wantFindings: []CheckError{{Message: "missing 'introduced' object in event"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotFindings := RangeHasIntroducedEvent(tt.args.json, &Config{Verbose: true})
			if diff := cmp.Diff(tt.wantFindings, gotFindings, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("RangeHasIntroducedEvent() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func makeManyEventRangeJSON(numEvents int, overlap bool) *gjson.Result {
	var sb strings.Builder
	sb.WriteString(`{"affected":[{"package":{"ecosystem":"PyPI","name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[`)
	for i := range numEvents {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"introduced":"1.0.%d"}`, i)
		if overlap && i == numEvents-1 {
			fmt.Fprintf(&sb, `,{"fixed":"1.0.%d"}`, 5)
		} else {
			fmt.Fprintf(&sb, `,{"fixed":"2.0.%d"}`, i)
		}
	}
	sb.WriteString(`]}]}]}`)
	res := gjson.Parse(sb.String())
	return &res
}

func TestRangeIsDistinct(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		json         *gjson.Result
		wantFindings []CheckError
	}{
		{
			name:         "distinct small range",
			json:         LoadTestData("../../testdata/CVE-2018-5407.json"),
			wantFindings: nil,
		},
		{
			name: "non-distinct small range",
			json: LoadTestData("../../testdata/nondistinct-CVE-2018-5407.json"),
			wantFindings: []CheckError{
				{Message: `overlapping event: "e818b74be2170fbe957a07b0da4401c2b694b3b8"`},
			},
		},
		{
			name: "unexpected non-GIT range without package",
			json: parseJSON(`{"affected":[{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`),
			wantFindings: []CheckError{
				{Message: `unexpected range type "ECOSYSTEM" for {"type":"ECOSYSTEM","events":[{"introduced":"0"}]}`},
			},
		},
		{
			name:         "distinct large range uses set lookup",
			json:         makeManyEventRangeJSON(20, false),
			wantFindings: nil,
		},
		{
			name: "overlapping large range uses set lookup",
			json: makeManyEventRangeJSON(20, true),
			wantFindings: []CheckError{
				{Message: `overlapping event: "1.0.5"`},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotFindings := RangeIsDistinct(tt.json, &Config{})
			if diff := cmp.Diff(tt.wantFindings, gotFindings, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("RangeIsDistinct() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
