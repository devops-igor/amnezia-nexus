package web

// Issue #1140: the VPN Overview's fourth signal is Transferred, replacing the
// retired Dataplane drops card. These assertions own the new card's markup, its
// measured and not-measured rendering, and the removal of the retired copy; the
// #955 acceptance file keeps its existing obligations unchanged.

import (
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

func TestVPNOverviewTransferredCardMarkup(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	doc, err := xhtml.Parse(strings.NewReader(fixture.TemplateHTML))
	if err != nil {
		t.Fatalf("parse vpn.html: %v", err)
	}

	signalNodes := findHTMLNodesByAttr(doc, "data-signal")
	var signals []string
	var card *xhtml.Node
	for _, n := range signalNodes {
		name := getHTMLNodeAttr(n, "data-signal")
		signals = append(signals, name)
		if name == "transferred" {
			card = n
		}
	}
	want := []string{"backends", "sessions", "throughput", "transferred"}
	if strings.Join(signals, ",") != strings.Join(want, ",") {
		t.Errorf("overview signals = %v, want %v", signals, want)
	}
	if card == nil {
		t.Fatal("the Overview has no data-signal=\"transferred\" card")
	}
	if findHTMLNodeByID(doc, "vpn-signal-transferred-value") == nil {
		t.Error("missing #vpn-signal-transferred-value")
	}
	if findHTMLNodeByID(doc, "vpn-signal-transferred-sub") == nil {
		t.Error("missing #vpn-signal-transferred-sub")
	}
	// The card reuses the Transferred column label and the existing cumulative-totals
	// copy, bound to THIS card rather than appearing anywhere on the page.
	cardText := getHTMLNodeText(card)
	if !strings.Contains(cardText, `vpn_col_transferred`) {
		t.Errorf("the Transferred card title must reuse vpn_col_transferred, got %q", cardText)
	}
	if !strings.Contains(cardText, `vpn_cumulative_totals`) {
		t.Errorf("the Transferred card supporting line must reuse vpn_cumulative_totals, got %q", cardText)
	}
	// The retired Dataplane drops card and its copy are absent from the template.
	for _, retired := range []string{
		`data-signal="drops"`,
		`id="vpn-signal-drops-value"`,
		`id="vpn-signal-drops-sub"`,
		`vpn_col_packet_loss`,
		`vpn_dataplane_drops_scope`,
		`vpn_signal_drops_since_reset`,
	} {
		if strings.Contains(fixture.TemplateHTML, retired) {
			t.Errorf("retired drops surface still present: %s", retired)
		}
	}
}

func TestVPNOverviewTransferredCardRendersCumulativeTotal(t *testing.T) {
	runVPNSignalAcceptance(t, `
const el = id => document.getElementById(id);
Telemetry.formatBytes = (bytes) => (bytes / 1048576).toFixed(2) + ' MB';
vpnRenderSignals({ rx_bytes: 1048576, tx_bytes: 2097152 });
assert.strictEqual(el('vpn-signal-transferred-value').textContent.replace(/ +/g, ' ').trim(), '3.00 MB',
    'both cumulative directions are summed and rendered through the byte formatter');
const card = document.querySelector('[data-signal="transferred"]');
assert(card, 'the Overview keeps four cards, the fourth being Transferred');
assert.strictEqual(card.querySelector('.stat-card-title').textContent.trim(), 'Transferred',
    'the card title is the Transferred label');
assert.strictEqual(el('vpn-signal-transferred-sub').textContent.trim(), 'Cumulative totals',
    'the supporting line reuses the cumulative-totals copy');
assert.strictEqual(document.querySelector('[data-signal="drops"]'), null, 'the Dataplane drops card is retired');
assert.strictEqual(el('vpn-signal-drops-value'), null, 'the drops value node is retired');
assert.strictEqual(el('vpn-signal-drops-sub'), null, 'the drops supporting line is retired');
`, "VPN_OVERVIEW_TRANSFERRED_RENDER_OK")
}

func TestVPNOverviewTransferredCardNotMeasuredCases(t *testing.T) {
	runVPNSignalAcceptance(t, `
const el = id => document.getElementById(id);
vpnRenderSignals(null);
assert.strictEqual(el('vpn-signal-transferred-value').textContent, 'Not measured',
    'an unavailable payload is not a zero');
vpnRenderSignals({ forwarder_available: false, rx_bytes: 1048576, tx_bytes: 2097152 });
assert.strictEqual(el('vpn-signal-transferred-value').textContent, 'Not measured',
    'a refused forwarder sample is not a measurement');
vpnRenderSignals({ rx_bytes: 1048576 });
assert.strictEqual(el('vpn-signal-transferred-value').textContent, 'Not measured',
    'one direction without the other is not a two-way total');
vpnRenderSignals({ rx_bytes: 1048576, tx_bytes: '2097152' });
assert.strictEqual(el('vpn-signal-transferred-value').textContent, 'Not measured',
    'a non-numeric counter is not a measurement');
`, "VPN_OVERVIEW_TRANSFERRED_NOT_MEASURED_OK")
}

func TestVPNOverviewTransferredCardMeasuredZero(t *testing.T) {
	runVPNSignalAcceptance(t, `
const el = id => document.getElementById(id);
Telemetry.formatBytes = (bytes) => bytes + ' B';
vpnRenderSignals({ rx_bytes: 0, tx_bytes: 0 });
assert.strictEqual(el('vpn-signal-transferred-value').textContent.replace(/ +/g, ' ').trim(), '0 B',
    'a sampled zero total is a measurement, not the not-measured state');
`, "VPN_OVERVIEW_TRANSFERRED_ZERO_OK")
}

func TestVPNOverviewTransferredCardLocales(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	for _, lang := range []string{"en", "ru", "fr", "zh", "fa"} {
		dict := fixture.Locale(lang)
		if strings.TrimSpace(dict["vpn_col_transferred"]) == "" {
			t.Errorf("%s missing the Transferred card title", lang)
		}
		if strings.TrimSpace(dict["vpn_cumulative_totals"]) == "" {
			t.Errorf("%s missing the cumulative-totals supporting line", lang)
		}
		for _, key := range []string{"vpn_col_packet_loss", "vpn_signal_drops_since_reset", "vpn_dataplane_drops_scope"} {
			if got, exists := dict[key]; exists {
				t.Errorf("%s still ships retired key %q = %q", lang, key, got)
			}
		}
	}
	if got := fixture.Locale("en")["vpn_col_transferred"]; got != "Transferred" {
		t.Errorf("en Transferred label = %q, want %q", got, "Transferred")
	}
}
