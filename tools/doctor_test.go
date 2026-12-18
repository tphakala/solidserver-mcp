package tools

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tphakala/ruori/policy"
)

// TestDoctorReportsPolicy pins that the doctor tool reports the effective
// policy of the catalog it was registered on: the access level, the toolset
// selection, the disabled and hidden tools and the protected and allowed lists. The report
// is read at call time from the finished registrar, so a report built before
// Finish or from another registrar would show an empty hidden list. The doctor
// checks themselves may fail against the fake appliance, so the test reads only
// the access object.
func TestDoctorReportsPolicy(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
	g := &Guardrails{
		ProtectedSpaces:  []string{"prod"},
		ProtectedZones:   []string{"corp.internal"},
		ProtectedSubnets: []string{"10.0.0.0/8"},
		AllowedSpaces:    []string{"dev"},
		AllowedZones:     []string{"lab.example.com"},
		AllowedSubnets:   mustPrefixes(t, "10.1.0.0/24", "2001:db8::/32"),
	}
	cs, c := connectCatalogWith(t, &CatalogOptions{
		Access:        policy.AccessRead,
		Toolsets:      []string{"dns"},
		DisabledTools: []string{"solidserver_dns_zone_list"},
		Guardrails:    g,
		Client:        client,
	})

	res := callTool(t, cs, "solidserver_doctor", `{}`)
	out := decodeFenced[DoctorOut](t, res)
	if len(out.Data) != 1 {
		t.Fatalf("expected one diagnostic record, got %d", len(out.Data))
	}
	got := out.Data[0].Access

	if got.Access != "read" {
		t.Errorf("access = %q, want read", got.Access)
	}
	if !slices.Equal(got.Toolsets, []string{"dns"}) {
		t.Errorf("toolsets = %v, want [dns]", got.Toolsets)
	}
	if !slices.Equal(got.DisabledTools, []string{"solidserver_dns_zone_list"}) {
		t.Errorf("disabled_tools = %v", got.DisabledTools)
	}
	if want := c.Hidden(); len(want) == 0 || !slices.Equal(got.HiddenTools, want) {
		t.Errorf("hidden_tools = %v, want the catalog's hidden set %v", got.HiddenTools, want)
	}
	if !slices.Contains(got.HiddenTools, "solidserver_dns_zone_list") || !slices.Contains(got.HiddenTools, "solidserver_ip_list") {
		t.Errorf("hidden_tools should hold the denied tool and a tool outside the toolset: %v", got.HiddenTools)
	}
	if !slices.Equal(got.ProtectedSpaces, g.ProtectedSpaces) ||
		!slices.Equal(got.ProtectedZones, g.ProtectedZones) ||
		!slices.Equal(got.ProtectedSubnets, g.ProtectedSubnets) {
		t.Errorf("protected lists not reported: %+v", got)
	}
	if !slices.Equal(got.AllowedSpaces, g.AllowedSpaces) ||
		!slices.Equal(got.AllowedZones, g.AllowedZones) ||
		!slices.Equal(got.AllowedSubnets, []string{"10.1.0.0/24", "2001:db8::/32"}) {
		t.Errorf("allowed lists not reported: %+v", got)
	}
}

// TestDoctorReportEncodesEmptyListsAsArrays pins that an unset list is [] and
// not null, so a client reading the report does not branch on two shapes.
func TestDoctorReportEncodesEmptyListsAsArrays(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusOK, `{"data":[]}`)
	cs := connectCatalog(t, &CatalogOptions{Access: policy.AccessFull, Client: client})

	text := resultText(callTool(t, cs, "solidserver_doctor", `{}`))
	for _, want := range []string{`"toolsets":[]`, `"disabled_tools":[]`, `"hidden_tools":[]`, `"protected_spaces":[]`, `"allowed_spaces":[]`, `"allowed_zones":[]`, `"allowed_subnets":[]`} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor output lacks %s: %s", want, text)
		}
	}
}
