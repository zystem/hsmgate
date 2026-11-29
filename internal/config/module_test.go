package config

import "testing"

func TestBareModuleNameMustBeTheOnlyModule(t *testing.T) {
	tok := func(m string) Token { return Token{Type: "pkcs11", Module: m} }
	for _, c := range []struct {
		modules []Token
		ok      bool
	}{
		{[]Token{tok("opensc-pkcs11.so")}, true},
		{[]Token{tok("opensc-pkcs11.so"), tok("opensc-pkcs11.so")}, true},
		{[]Token{tok("/a/m.so"), tok("/b/m.so"), {Type: "soft"}}, true},
		{[]Token{tok("opensc-pkcs11.so"), tok("/usr/lib/opensc-pkcs11.so")}, false},
	} {
		if err := oneNamePerModule(c.modules); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.modules, err)
		}
	}
}
