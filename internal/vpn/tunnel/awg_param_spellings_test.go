package tunnel

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// awgClientOnlyParameterTags are the AWGParams fields no server configuration
// can carry: the client-only CPS blobs, the client-side content padding and the
// client addressing the panel allocates. They are the panel's own copy, so they
// are deliberately outside the verified-parameter table.
var awgClientOnlyParameterTags = map[string]bool{
	"i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
	"content_padding_addition": true,
	"subnet_address":           true,
	"subnet_cidr":              true,
	"subnet_ip":                true,
	"dns1":                     true,
	"dns2":                     true,
}

// awgParamField returns the AWGParams field whose json tag names the canonical
// parameter. The mapping comes from the struct's own tags, so this test cannot
// keep a second copy of the parameter table.
func awgParamField(t *testing.T, params *awg.AWGParams, canonical string) reflect.Value {
	t.Helper()
	value := reflect.ValueOf(params).Elem()
	typ := value.Type()
	for i := 0; i < typ.NumField(); i++ {
		if strings.Split(typ.Field(i).Tag.Get("json"), ",")[0] == canonical {
			return value.Field(i)
		}
	}
	t.Fatalf("%q is not an AWGParams field", canonical)
	return reflect.Value{}
}

// The verified-parameter table must name exactly the server-derived fields of
// AWGParams, and no two parameters may share a spelling after normalization: a
// shared spelling would make one parameter's refresh overwrite another's value.
func TestAWGParameterTableMatchesTheServerDerivedFields(t *testing.T) {
	value := reflect.ValueOf(&awg.AWGParams{}).Elem()
	typ := value.Type()
	serverDerived := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if awgClientOnlyParameterTags[tag] {
			continue
		}
		serverDerived[tag] = true
	}

	defined := map[string]bool{}
	seenByNormalizedSpelling := map[string]string{}
	for _, param := range health.AWGParameters() {
		defined[param.Canonical] = true
		keys := health.AWGParameterKeys(param.Canonical)
		if len(keys) == 0 || keys[0] != param.Canonical {
			t.Errorf("parameter %q: keys = %v, want the canonical spelling first", param.Canonical, keys)
		}
		for _, spelling := range keys {
			normalized := health.NormalizeAWGParameterKey(spelling)
			if other, seen := seenByNormalizedSpelling[normalized]; seen && other != param.Canonical {
				t.Errorf("spelling %q of %q normalizes to %q, which %q already uses", spelling, param.Canonical, normalized, other)
				continue
			}
			seenByNormalizedSpelling[normalized] = param.Canonical
		}
	}
	for tag := range serverDerived {
		if !defined[tag] {
			t.Errorf("AWGParams field %q is server-derived but the parameter table does not define it", tag)
		}
	}
	for tag := range defined {
		if !serverDerived[tag] {
			t.Errorf("the parameter table defines %q, which is not a server-derived AWGParams field", tag)
		}
	}
}

// Each reader resolves the parameters it consumes through the shared table, so a
// spelling added to the table is a spelling every reader accepts. This walks the
// table and asks each reader in turn: the metadata decoder used by backend
// attachment and client configuration, the device renderer, and the probe
// extractors.
func TestEveryReaderResolvesEveryStoredParameterSpelling(t *testing.T) {
	profile, err := awg.GenerateAWGParams("pro", true)
	if err != nil {
		t.Fatalf("generate profile parameters: %v", err)
	}
	profile.Port = "51820"
	if profile.RandomTrailers == "" {
		profile.RandomTrailers = "on"
	}
	if profile.DisableCookies == "" {
		profile.DisableCookies = "on"
	}
	explicit := map[string]bool{}
	for _, name := range health.AWGExplicitObfuscationParameters() {
		explicit[name] = true
	}

	for _, param := range health.AWGParameters() {
		want := awgParamField(t, profile, param.Canonical).String()
		if want == "" {
			t.Fatalf("fixture: the pro profile carries no %q", param.Canonical)
		}
		for _, spelling := range health.AWGParameterKeys(param.Canonical) {
			t.Run(param.Canonical+"/"+spelling, func(t *testing.T) {
				stored := map[string]any{spelling: want}

				if got := awgParamField(t, awg.AWGParamsFromMap(stored), param.Canonical).String(); got != want {
					t.Errorf("the metadata decoder reads %q from %q, want %q", got, spelling, want)
				}
				if got, ok := lookupAWGParamStr(stored, health.AWGParameterKeys(param.Canonical)...); !ok || got != want {
					t.Errorf("the device renderer reads %q from %q (found=%t), want %q", got, spelling, ok, want)
				}

				switch param.Canonical {
				case health.AWGParamHeaderProtectionKey:
					if got := health.ExtractHeaderProtectionKey(stored); got != want {
						t.Errorf("the probe extractor reads header protection %q from %q, want %q", got, spelling, want)
					}
				case health.AWGParamInitMagicHeader, health.AWGParamResponseMagicHeader:
					h1, h2, _, _, found := health.ExtractAWGExplicitRanges(stored)
					got := h1
					if param.Canonical == health.AWGParamResponseMagicHeader {
						got = h2
					}
					expected, err := models.ParseHeaderRange(want)
					if err != nil || !found || got != expected {
						t.Errorf("the probe extractor reads %q from %q as %v (found=%t), want %v", param.Canonical, spelling, got, found, expected)
					}
				case health.AWGParamInitPacketJunkSize, health.AWGParamResponsePacketJunkSize:
					_, _, s1, s2, found := health.ExtractAWGExplicitParams(stored)
					got := s1
					if param.Canonical == health.AWGParamResponsePacketJunkSize {
						got = s2
					}
					expected, err := strconv.Atoi(want)
					if err != nil || !found || got != expected {
						t.Errorf("the probe extractor reads %q from %q as %d (found=%t), want %d", param.Canonical, spelling, got, found, expected)
					}
				default:
					// A parameter the primary extractors do not return must still
					// be observed as an explicit obfuscation configuration.
					if explicit[param.Canonical] {
						if _, _, _, _, found := health.ExtractAWGExplicitParams(stored); !found {
							t.Errorf("the probe extractor does not observe %q stored as %q", param.Canonical, spelling)
						}
					}
				}
			})
		}
	}
}
