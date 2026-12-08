package tenantref

import "testing"

func TestParse(t *testing.T) {
	for input, names := range map[string][2]string{
		"pay#prod":         {"prod", "pay"},
		"prod/pay":         {"prod", "pay"},
		"pay#prod#primary": {"prod#primary", "pay"},
		"prod#primary/pay": {"prod#primary", "pay"},
		"prod/pay/shard":   {"prod", "pay/shard"},
	} {
		cluster, tenant, ok := Parse(input)
		if !ok || cluster != names[0] || tenant != names[1] {
			t.Errorf("Parse(%q) = %q, %q, %v; want cluster %q tenant %q", input, cluster, tenant, ok, names[0], names[1])
		}
	}
	for _, input := range []string{"pay", "prod/", "/pay", "pay#", "#prod", ""} {
		if _, _, ok := Parse(input); ok {
			t.Errorf("Parse(%q) succeeded for an incomplete target", input)
		}
	}
}

func TestConfirms(t *testing.T) {
	for input, want := range map[string]bool{
		"pay#prod": true, "prod/pay": true, " pay#prod ": true,
		"pay#test": false, "test/pay": false, "PAY#prod": false, "prod": false, "pay": false, "": false,
	} {
		if got := Confirms(input, "prod", "pay"); got != want {
			t.Errorf("Confirms(%q, prod, pay) = %v; want %v", input, got, want)
		}
	}
}
