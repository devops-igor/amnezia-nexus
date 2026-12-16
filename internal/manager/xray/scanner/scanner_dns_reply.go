package scanner

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// maxAliasChain bounds the CNAME links one reply may follow, so a cyclic or
// absurd chain is refused instead of walked forever.
const maxAliasChain = 16

// dnsResponseBlock is one resolver reply printed in the verbose section format
// that both dig(1) and host(1) -v emit: the header status, the truncation flag,
// the question the reply answers and the raw answer and authority record lines.
type dnsResponseBlock struct {
	status    string
	truncated bool
	question  []string
	answer    []string
	authority []string
}

// Verbose resolver output section names this package reads.
const (
	dnsSectionQuestion  = "question"
	dnsSectionAnswer    = "answer"
	dnsSectionAuthority = "authority"
)

// parseFamilyObservation classifies one family-specific DNS reply for the
// queried host. A nil error with no addresses is a terminal negative answer for
// this family; addresses are the complete terminal address set for the query.
// The reply is attributed to the query that produced it: a question section,
// when the utility prints one, must name the queried host and family, and the
// answer chain is always rooted at that host. Any reply that does not prove a
// terminal positive or negative answer for the queried destination is an
// error, so an unfinished lookup can never read as an empty family.
func parseFamilyObservation(host string, family addressFamily, stdout string, exitCode int) ([]net.IP, error) {
	if exitCode != 0 {
		return nil, fmt.Errorf("resolver exited %d", exitCode)
	}
	block, err := finalDNSResponseBlock(stdout)
	if err != nil {
		return nil, err
	}
	if err := checkDNSResponseHeader(block); err != nil {
		return nil, err
	}
	if err := checkDNSResponseQuestion(block.question, host, family); err != nil {
		return nil, err
	}
	ips, terminal, aliased, err := parseFamilyAnswer(family, host, block.answer)
	if err != nil {
		return nil, err
	}
	if len(ips) > 0 {
		return ips, nil
	}
	if err := requireTerminalNegativeAnswer(block.authority, terminal, aliased); err != nil {
		return nil, err
	}
	return nil, nil
}

// finalDNSResponseBlock returns the last reply block printed by the resolver
// utility; a retried or search-list query prints earlier blocks that were not
// the answer the utility settled on.
func finalDNSResponseBlock(stdout string) (dnsResponseBlock, error) {
	blocks, err := parseDNSResponseBlocks(stdout)
	if err != nil {
		return dnsResponseBlock{}, err
	}
	return blocks[len(blocks)-1], nil
}

// parseDNSResponseBlocks splits verbose resolver output into reply blocks.
func parseDNSResponseBlocks(stdout string) ([]dnsResponseBlock, error) {
	var (
		blocks  []dnsResponseBlock
		section string
	)
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "->>HEADER<<-") {
			status, ok := dnsHeaderStatus(line)
			if !ok {
				return nil, errors.New("resolver output carries no DNS status")
			}
			blocks = append(blocks, dnsResponseBlock{status: status})
			section = ""
			continue
		}
		if len(blocks) == 0 {
			continue
		}
		section = applyDNSResponseLine(&blocks[len(blocks)-1], line, section)
	}
	if len(blocks) == 0 {
		return nil, errors.New("resolver output carries no DNS response")
	}
	return blocks, nil
}

// applyDNSResponseLine adds one non-header reply line to its block and returns
// the section that subsequent record lines belong to. A blank line ends the
// current section, as it does in the verbose output itself.
func applyDNSResponseLine(block *dnsResponseBlock, line, section string) string {
	switch {
	case line == "":
		return ""
	case strings.HasPrefix(line, ";; flags:"):
		block.truncated = dnsFlagsTruncated(line)
	case strings.HasSuffix(line, "SECTION:"):
		return dnsSectionName(line)
	case strings.HasPrefix(line, ";"):
		if section == dnsSectionQuestion {
			appendQuestionLine(block, line)
		}
	case section == dnsSectionAnswer:
		block.answer = append(block.answer, line)
	case section == dnsSectionAuthority:
		block.authority = append(block.authority, line)
	}
	return section
}

// appendQuestionLine records one question-section line, which the verbose
// format prefixes with a comment marker.
func appendQuestionLine(block *dnsResponseBlock, line string) {
	if record := strings.TrimSpace(strings.TrimPrefix(line, ";")); record != "" {
		block.question = append(block.question, record)
	}
}

// dnsSectionName maps a verbose section marker to the section its following
// record lines belong to; sections this package does not read map to "".
func dnsSectionName(marker string) string {
	switch {
	case strings.Contains(marker, "QUESTION SECTION"):
		return dnsSectionQuestion
	case strings.Contains(marker, "ANSWER SECTION"):
		return dnsSectionAnswer
	case strings.Contains(marker, "AUTHORITY SECTION"):
		return dnsSectionAuthority
	default:
		return ""
	}
}

// dnsHeaderStatus extracts the DNS status word from a verbose header line.
func dnsHeaderStatus(header string) (string, bool) {
	_, after, found := strings.Cut(header, "status:")
	if !found {
		return "", false
	}
	status := strings.TrimSpace(strings.SplitN(after, ",", 2)[0])
	if status == "" {
		return "", false
	}
	return status, true
}

// dnsFlagsTruncated reports whether the reply carried the TC (truncated) flag;
// a truncated reply may hold only part of the family's address set.
func dnsFlagsTruncated(line string) bool {
	_, after, _ := strings.Cut(line, ";; flags:")
	flags, _, _ := strings.Cut(after, ";")
	for _, flag := range strings.Fields(flags) {
		if strings.EqualFold(flag, "tc") {
			return true
		}
	}
	return false
}

// checkDNSResponseHeader refuses a reply that cannot be a complete terminal
// answer: a truncated response omits records, and any status other than
// NOERROR is a failed lookup.
func checkDNSResponseHeader(block dnsResponseBlock) error {
	if block.truncated {
		return errors.New("resolver reply is truncated; the answer may be incomplete")
	}
	if block.status != "NOERROR" {
		return fmt.Errorf("resolver returned status %s", block.status)
	}
	return nil
}

// checkDNSResponseQuestion verifies that the question the utility printed for
// the reply names the queried host and family. dig run with +noall prints no
// question section at all, so an absent question is not by itself a mismatch;
// the answer chain is always rooted at the queried host, and the negative proof
// is checked against the terminal owner of that chain.
func checkDNSResponseQuestion(question []string, host string, family addressFamily) error {
	if len(question) == 0 {
		return nil
	}
	if len(question) > 1 {
		return fmt.Errorf("resolver reply names %d questions; the query it answers is ambiguous", len(question))
	}
	fields := strings.Fields(question[0])
	if len(fields) < 3 || !strings.EqualFold(fields[1], "IN") {
		return fmt.Errorf("unrecognized question record %q", question[0])
	}
	name, ok := absoluteDNSName(fields[0])
	if !ok {
		return fmt.Errorf("question name %q is not an absolute name", fields[0])
	}
	if name != AbsoluteQueriedDNSName(host) {
		return fmt.Errorf("resolver reply is for %q, not the queried name %q", fields[0], host)
	}
	if !strings.EqualFold(fields[2], string(family)) {
		return fmt.Errorf("resolver reply answers type %s, not the queried type %s", fields[2], family)
	}
	return nil
}

// AbsoluteQueriedDNSName normalizes a hostname to the lowercase absolute
// (root-dot) form used as the deployment-host resolver query, as the name the
// resolver utilities print for it, and as the managed runtime destination
// host. An absolute name keeps the deployment resolver's search list and ndots
// setting from substituting a suffix-expanded name for the authorized one, so
// the proved identity and the dialed identity are the same name.
func AbsoluteQueriedDNSName(host string) string {
	name := strings.ToLower(strings.TrimSpace(host))
	if name == "" || strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// absoluteDNSName normalizes a name printed by a DNS utility and reports
// whether it is absolute. A relative name in a record is refused rather than
// guessed against the zone or the queried name.
func absoluteDNSName(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" || name == "." || !strings.HasSuffix(name, ".") {
		return "", false
	}
	return name, true
}

// dnsAnswerRecord is one answer-section record attributed to the owner it is
// printed for.
type dnsAnswerRecord struct {
	owner      string
	recordType string
	target     string
	ip         net.IP
}

// parseFamilyAnswer parses the answer section of a reply for the queried host,
// walks the linked CNAME owner/target chain from that host to its terminal
// owner, and returns the terminal addresses of the queried family. Every alias
// record must belong to the walked chain and every address record must belong
// to the terminal owner: an unrelated, unlinked or ambiguous answer is an error
// instead of a partial address set.
func parseFamilyAnswer(family addressFamily, host string, lines []string) ([]net.IP, string, bool, error) {
	records, err := parseAnswerRecords(family, lines)
	if err != nil {
		return nil, "", false, err
	}
	cnames, addresses, err := splitAliasRecords(records)
	if err != nil {
		return nil, "", false, err
	}
	queryName := AbsoluteQueriedDNSName(host)
	terminal, aliased, chain, err := followAliasChain(queryName, cnames)
	if err != nil {
		return nil, "", false, err
	}
	if err := checkAliasRecordsOnChain(queryName, cnames, chain); err != nil {
		return nil, "", false, err
	}
	ips, err := terminalAddresses(addresses, terminal, queryName)
	if err != nil {
		return nil, "", false, err
	}
	return ips, terminal, aliased, nil
}

// splitAliasRecords partitions answer records into the alias map keyed by
// owner and the address records, refusing two conflicting targets for one
// alias owner.
func splitAliasRecords(records []dnsAnswerRecord) (map[string]string, []dnsAnswerRecord, error) {
	cnames := make(map[string]string)
	var addresses []dnsAnswerRecord
	for _, rec := range records {
		if rec.recordType != "CNAME" {
			addresses = append(addresses, rec)
			continue
		}
		if previous, seen := cnames[rec.owner]; seen && previous != rec.target {
			return nil, nil, fmt.Errorf("answer carries conflicting aliases for %q (%q and %q)", rec.owner, previous, rec.target)
		}
		cnames[rec.owner] = rec.target
	}
	return cnames, addresses, nil
}

// followAliasChain walks the linked alias chain from the queried name to its
// terminal owner, refusing a chain longer than maxAliasChain or a loop.
func followAliasChain(queryName string, cnames map[string]string) (string, bool, map[string]bool, error) {
	terminal := queryName
	chain := map[string]bool{queryName: true}
	for steps := 0; ; steps++ {
		next, ok := cnames[terminal]
		if !ok {
			return terminal, terminal != queryName, chain, nil
		}
		if steps >= maxAliasChain {
			return "", false, nil, fmt.Errorf("alias chain from %q exceeds %d links", queryName, maxAliasChain)
		}
		if chain[next] {
			return "", false, nil, fmt.Errorf("alias chain from %q loops at %q", queryName, next)
		}
		terminal = next
		chain[terminal] = true
	}
}

// checkAliasRecordsOnChain refuses an alias record whose owner the walked
// chain never reaches, which makes the answer unrelated to the query.
func checkAliasRecordsOnChain(queryName string, cnames map[string]string, chain map[string]bool) error {
	for owner := range cnames {
		if !chain[owner] {
			return fmt.Errorf("answer carries an unrelated alias for %q outside the chain from %q", owner, queryName)
		}
	}
	return nil
}

// terminalAddresses collects the address records owned by the chain's terminal
// owner and refuses an address attributed to any other name.
func terminalAddresses(addresses []dnsAnswerRecord, terminal, queryName string) ([]net.IP, error) {
	ips := make([]net.IP, 0, len(addresses))
	for _, rec := range addresses {
		if rec.owner != terminal {
			return nil, fmt.Errorf("answer carries a %s record for %q, which is not the terminal owner %q of the query for %q",
				rec.recordType, rec.owner, terminal, queryName)
		}
		ips = append(ips, rec.ip)
	}
	return ips, nil
}

// parseAnswerRecords decodes every answer-section record and refuses a record
// this classifier cannot attribute.
func parseAnswerRecords(family addressFamily, lines []string) ([]dnsAnswerRecord, error) {
	var records []dnsAnswerRecord
	for _, line := range lines {
		rec, err := parseAnswerRecord(family, line)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, nil
}

// parseAnswerRecord decodes one answer-section line: a wrong class, an unknown
// record type, an address of the other family, a relative owner or malformed
// rdata is refused rather than guessed.
func parseAnswerRecord(family addressFamily, line string) (dnsAnswerRecord, error) {
	fields := strings.Fields(line)
	if len(fields) < 5 || !strings.EqualFold(fields[2], "IN") {
		return dnsAnswerRecord{}, fmt.Errorf("unrecognized answer record %q", line)
	}
	owner, ok := absoluteDNSName(fields[0])
	if !ok {
		return dnsAnswerRecord{}, fmt.Errorf("answer owner %q is not an absolute name", fields[0])
	}
	switch fields[3] {
	case "CNAME":
		return parseAliasRecord(owner, fields[4])
	case string(family):
		return parseAddressRecord(family, owner, fields[4], line)
	default:
		return dnsAnswerRecord{}, fmt.Errorf("unexpected %s record in a %s answer: %q", fields[3], string(family), line)
	}
}

// parseAliasRecord builds one alias answer record from an absolute owner and
// target.
func parseAliasRecord(owner, rawTarget string) (dnsAnswerRecord, error) {
	target, ok := absoluteDNSName(rawTarget)
	if !ok {
		return dnsAnswerRecord{}, fmt.Errorf("alias target %q is not an absolute name", rawTarget)
	}
	return dnsAnswerRecord{owner: owner, recordType: "CNAME", target: target}, nil
}

// parseAddressRecord builds one address answer record of the queried family.
func parseAddressRecord(family addressFamily, owner, rawIP, line string) (dnsAnswerRecord, error) {
	ip := net.ParseIP(rawIP)
	if ip == nil || familyOfIP(ip) != family {
		return dnsAnswerRecord{}, fmt.Errorf("unrecognized %s answer %q", string(family), line)
	}
	return dnsAnswerRecord{owner: owner, recordType: string(family), ip: ip}, nil
}

// dnsAuthorityRecord is one authority-section record: the zone that owns it
// and its type. The negative proof is evaluated from these ownership facts.
type dnsAuthorityRecord struct {
	zone       string
	recordType string
}

// parseAuthorityRecords decodes the authority section and refuses a record the
// classifier cannot read as a proof.
func parseAuthorityRecords(lines []string) ([]dnsAuthorityRecord, error) {
	var records []dnsAuthorityRecord
	for _, line := range lines {
		rec, err := parseAuthorityRecord(line)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, nil
}

// parseAuthorityRecord decodes one authority-section line: a relative owner,
// an unknown type or malformed or truncated SOA/NS rdata is refused instead of
// being accepted as a parseable proof.
func parseAuthorityRecord(line string) (dnsAuthorityRecord, error) {
	fields := strings.Fields(line)
	if len(fields) < 4 || !strings.EqualFold(fields[2], "IN") {
		return dnsAuthorityRecord{}, fmt.Errorf("unrecognized authority record %q", line)
	}
	zone, ok := absoluteDNSName(fields[0])
	if !ok {
		return dnsAuthorityRecord{}, fmt.Errorf("authority owner %q is not an absolute name", fields[0])
	}
	switch fields[3] {
	case "SOA":
		if err := validateSOARecord(fields, line); err != nil {
			return dnsAuthorityRecord{}, err
		}
		return dnsAuthorityRecord{zone: zone, recordType: "SOA"}, nil
	case "NS":
		if len(fields) < 5 {
			return dnsAuthorityRecord{}, fmt.Errorf("NS record %q has no nameserver", line)
		}
		if _, ok := absoluteDNSName(fields[4]); !ok {
			return dnsAuthorityRecord{}, fmt.Errorf("NS record %q has no absolute nameserver", line)
		}
		return dnsAuthorityRecord{zone: zone, recordType: "NS"}, nil
	default:
		return dnsAuthorityRecord{}, fmt.Errorf("unrecognized authority record %q", line)
	}
}

// validateSOARecord refuses an SOA whose rdata is incomplete or names a
// relative primary nameserver or hostmaster, which proves nothing.
func validateSOARecord(fields []string, line string) error {
	if len(fields) < 11 {
		return fmt.Errorf("incomplete SOA record %q: the negative proof is not parseable", line)
	}
	if _, ok := absoluteDNSName(fields[4]); !ok {
		return fmt.Errorf("SOA record %q has no absolute primary nameserver", line)
	}
	if _, ok := absoluteDNSName(fields[5]); !ok {
		return fmt.Errorf("SOA record %q has no absolute hostmaster name", line)
	}
	return nil
}

// requireTerminalNegativeAnswer refuses an empty family that the reply does
// not prove to be a terminal negative answer for the destination queried.
// RFC 2308 section 2.2: a Type 1 NODATA answer is NOERROR with no record of
// the queried type and an SOA for the zone that covers the final name of the
// answer (the alias chain's terminal owner when the answer aliases). The same
// zone's apex NS set may accompany that SOA; a referral instead carries NS
// records without a covering SOA, or NS records for a child zone. An SOA for a
// foreign zone proves nothing about the destination, and two SOA records are
// ambiguous; both are refused rather than read as a negative answer.
func requireTerminalNegativeAnswer(authority []string, terminal string, aliased bool) error {
	records, err := parseAuthorityRecords(authority)
	if err != nil {
		return err
	}
	soaZones, nsZones := authorityZones(records)
	if len(soaZones) == 0 {
		return missingNegativeProof(nsZones, aliased)
	}
	if len(soaZones) > 1 {
		return fmt.Errorf("resolver authority section carries %d SOA records; the terminal negative proof is ambiguous", len(soaZones))
	}
	return checkCoveringNegativeProof(soaZones[0], nsZones, terminal)
}

// authorityZones groups authority record owners by the role their type plays
// in a terminal negative proof.
func authorityZones(records []dnsAuthorityRecord) (soaZones, nsZones []string) {
	for _, rec := range records {
		switch rec.recordType {
		case "SOA":
			soaZones = append(soaZones, rec.zone)
		case "NS":
			nsZones = append(nsZones, rec.zone)
		}
	}
	return soaZones, nsZones
}

// missingNegativeProof names the shape that carried no SOA: NS records alone
// are a referral, anything else lacks a terminal proof.
func missingNegativeProof(nsZones []string, aliased bool) error {
	if len(nsZones) > 0 {
		return errors.New("resolver authority section carries a delegation (NS), not a terminal negative answer")
	}
	return missingAuthorityProofError(aliased)
}

// checkCoveringNegativeProof accepts a covering SOA with the zone's own NS set
// and refuses a foreign zone or a referral NS for another zone.
func checkCoveringNegativeProof(zone string, nsZones []string, terminal string) error {
	if !dnsZoneCovers(zone, terminal) {
		return fmt.Errorf("authority SOA is for zone %q, which does not cover the destination %q; the negative proof is unrelated", zone, strings.TrimSuffix(terminal, "."))
	}
	for _, nsZone := range nsZones {
		if nsZone != zone {
			return fmt.Errorf("resolver authority section carries a delegation (NS) for %q alongside the SOA for %q, not a terminal negative answer", nsZone, zone)
		}
	}
	return nil
}

// dnsZoneCovers reports whether a zone owns a name: the name is the zone apex
// or a descendant of it, both in absolute lowercase form.
func dnsZoneCovers(zone, name string) bool {
	return zone != "" && name != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

// missingAuthorityProofError names the shape that lacked a terminal proof.
func missingAuthorityProofError(aliased bool) error {
	if aliased {
		return errors.New("alias chain has no terminal answer: authority section carries no SOA for the aliased destination")
	}
	return errors.New("empty answer has no terminal negative answer: authority section carries no SOA")
}
