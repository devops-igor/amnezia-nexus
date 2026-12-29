/* Boot for the merged VPN page.
 *
 * /vpn is one document with three sections. This module owns the three things that
 * are only true because the sections share a document:
 *
 *   Activation. A section's controllers are loaded and started only when its surface
 *   approaches the visible viewport, receives focus, is jumped to, or is named by a
 *   fragment or an Inspect target. The Overview controllers load with the page, so
 *   the four signals and the health headline never wait for the inventory, the
 *   diagnostics read or the chart module. Nothing a section owns is requested on
 *   ordinary arrival.
 *
 *   One status stream. Overview and the health headline are two renderings of one
 *   measurement, so they read it once per tick: the status sample the Overview load
 *   returns is the same object the health renderer is given. Nothing else is awaited
 *   on that path - the sessions read belongs to the sessions stream, and a slow or
 *   failing sessions request must not hold the health sample or the next tick.
 *   Branding the inventory traffic or a second diagnostics loop onto the same sample
 *   is exactly how the two surfaces start disagreeing about what the dataplane is
 *   doing.
 *
 *   Landing. The jump rail, a cold fragment and a browser Back/Forward all end at
 *   the same function: mount the owning section, open only the disclosures the
 *   target needs, scroll it clear of the shell bar, and put focus on the heading
 *   (or the target when it can take focus). The jump rail itself is in the page and
 *   scrolls away, so it is not part of the clearance - the stylesheet publishes one
 *   landing line and the section marker is measured against that same number. The
 *   landing always uses the resolver's CANONICAL target, so a legacy id whose node no
 *   longer exists still lands where the id means. Polling never lands anywhere, so a
 *   tick cannot move the reader.
 */
(function () {
    'use strict';

    var SECTION_IDS = {
        overview: 'overview-region',
        backends: 'backends',
        diagnostics: 'diagnostics-region'
    };

    // Which sections have been activated. Overview and diagnostics are not here:
    // the status tick paints the Overview, and the diagnostics section's own
    // controllers are loaded by name when the section is activated.
    var mounted = { backends: false, diagnostics: false };

    // The in-flight activation of each section. A second jump, a second fragment or
    // a re-entry returns the same promise instead of loading or starting twice.
    var mounting = { backends: null, diagnostics: null };

    // Modules this page loaded already, by the name the section declared. A module
    // registers itself with vpnMarkModule (common.js), so a harness or a shell that
    // included it up front is not fetched a second time.
    var moduleLoads = {};

    // The surfaces this boot observed, so activation can read the section metadata from
    // the element it watches instead of searching the document again.
    var observedSurfaces = [];

    var statusPollStarted = false;
    var sessionPollStarted = false;
    var backendPollStarted = false;
    var railMarked = false;

    // The first landing waits for the first completed tick. Landing at
    // DOMContentLoaded races the browser's own fragment handling: the reader's focus
    // is placed on the destination and then cleared again in the same frame, which
    // leaves it on the document body. Waiting for the tick the page needs anyway is
    // what the per-document pages did, and one tick is not a poll landing - the
    // landing runs once, guarded below.
    var firstLandingDone = false;
    var firstTickWaiters = [];

    // Classes of landing that are allowed to move focus. A poll is never one.
    var LANDING_CLICK = 'click';
    var LANDING_FRAGMENT = 'fragment';

    function byId(id) {
        return document.getElementById(id);
    }

    // vpnLocation is the window's location, or null where the host has none. A page
    // boot can run before a location exists; landing is then simply not possible,
    // and nothing else about the page depends on it.
    function vpnLocation() {
        return (typeof window !== 'undefined' && window.location) ? window.location : null;
    }

    // on binds a listener only where the target can hold one. A harness that renders
    // the page's markup without an event-capable window still gets a usable module:
    // nothing can dispatch to a listener it never took.
    function on(target, type, handler, options) {
        if (target && typeof target.addEventListener === 'function') {
            target.addEventListener(type, handler, options);
        }
    }

    function sectionElement(section) {
        var id = SECTION_IDS[section];
        return id ? byId(id) : null;
    }

    // ---- Deferred module loading ---------------------------------------------

    // vpnDeclaredModules reads the "name=url" pairs an element declares in
    // data-vpn-modules. The URL comes from the template's asset_url, so a deferred
    // module is requested under the digest of its own bytes exactly like an eager
    // one; this loader never spells an asset path or a version of its own.
    function vpnDeclaredModules(el) {
        var declared = el && el.getAttribute ? el.getAttribute('data-vpn-modules') : null;
        if (!declared) return [];
        var parts = String(declared).split(/\s+/);
        var modules = [];
        for (var i = 0; i < parts.length; i++) {
            var pair = parts[i];
            if (!pair) continue;
            var cut = pair.indexOf('=');
            if (cut <= 0) continue;
            modules.push({ name: pair.slice(0, cut), url: pair.slice(cut + 1) });
        }
        return modules;
    }

    // vpnLoadModules loads each declared module once, in declaration order, and
    // resolves when they are all present. A module that is already registered - by
    // an earlier load, or because the shell included it - resolves immediately, so a
    // repeat activation costs no request and a double include cannot happen.
    function vpnLoadModules(modules) {
        var pending = [];
        for (var i = 0; i < modules.length; i++) {
            pending.push(vpnLoadModule(modules[i]));
        }
        return Promise.all(pending).then(function () { return true; });
    }

    // vpnLoadModule loads one declared module and resolves when it is present.
    //
    // The DECISION lives here - already registered, already in flight, otherwise fetch -
    // and only the fetch is behind the seam. A case can then hold the fetch open and
    // still see the same idempotency the page relies on: a module that is present is
    // never requested again, whoever performs the request.
    function vpnLoadModule(module) {
        if (!module || !module.name) return Promise.resolve(false);
        if (typeof vpnModuleRegistered === 'function' && vpnModuleRegistered(module.name)) {
            return Promise.resolve(true);
        }
        if (moduleLoads[module.name]) return moduleLoads[module.name];
        var impl = (typeof window !== 'undefined' && typeof window.vpnLoadModuleImpl === 'function')
            ? window.vpnLoadModuleImpl
            : vpnLoadScriptModule;
        var promise = Promise.resolve(impl(module));
        moduleLoads[module.name] = promise;
        return promise;
    }

    function vpnLoadScriptModule(module) {
        if (!module || !module.url || typeof document === 'undefined' || !document.createElement) {
            return Promise.resolve(false);
        }
        return new Promise(function (resolve) {
            var script = document.createElement('script');
            script.src = module.url;
            // A classic blocking script, like the ones the shell ships: the module
            // must be evaluated before the controller that uses it, and the order of
            // the declared pairs is the dependency order.
            var done = function (ok) {
                moduleLoads[module.name] = null;
                resolve(ok);
            };
            script.onload = function () { done(true); };
            script.onerror = function () { done(false); };
            (document.body || document.documentElement).appendChild(script);
        });
    }

    // vpnModulesReady reports whether every module a section declares is already
    // evaluated. It is the difference between "this press landed on a live control"
    // and "this press landed on markup whose controller has not arrived": only the
    // second one needs replaying, and replaying the first would run the action twice.
    function vpnModulesReady(modules) {
        for (var i = 0; i < modules.length; i++) {
            if (typeof vpnModuleRegistered !== 'function' || !vpnModuleRegistered(modules[i].name)) return false;
        }
        return true;
    }

    // ---- Landing and tracking geometry ---------------------------------------

    // vpnTopChromeHeight is the shell chrome a landing has to clear: the phone's
    // sticky top bar. Below 1024 the bar is shown; from 1024 the sidebar is a column
    // beside the content rather than a band across it, so nothing of the shell covers
    // the top and a bar that is not displayed measures nothing.
    //
    // The jump rail is deliberately NOT part of this. The rail sits in the page and
    // scrolls away with the content it names, so its rectangle at the moment of a
    // landing describes where the reader happens to be, not what could cover the
    // target. Deriving a clearance from it made the landing depend on that position.
    function vpnTopChromeHeight() {
        if (typeof document === 'undefined' || typeof getComputedStyle !== 'function') return 0;
        var bar = document.querySelector ? document.querySelector('.mobile-topbar') : null;
        if (!bar || typeof bar.getBoundingClientRect !== 'function') return 0;
        var style = getComputedStyle(bar);
        if (!style || style.display === 'none') return 0;
        var box = bar.getBoundingClientRect();
        return box && box.height > 0 ? Math.round(box.height) : 0;
    }

    // vpnLandingLine is the single viewport line the page uses twice: a landing places
    // the target's top edge on it, and section tracking treats a section whose top has
    // passed it as reached. One number, so a landing cannot put a heading somewhere the
    // marker does not recognise, which is how "the jump reached the section but the rail
    // still named the previous one" happened.
    //
    // The value is READ OFF A LANDING TARGET rather than off the custom property. The
    // stylesheet declares that property with `calc()` below 1024, and a custom property
    // is substituted as written: reading `--vpn-landing-offset` there yields the literal
    // "calc(60px + 16px)", which parseFloat turns into NaN. The CSS engine resolves the
    // value for the property that consumes it, so the resolved `scroll-margin-top` of a
    // landing target is the number the browser will actually place a landing at - and the
    // page title is one of those targets on every width.
    function vpnLandingLine() {
        if (typeof getComputedStyle === 'function' && typeof document !== 'undefined') {
            var probe = document.querySelector ? document.querySelector('.vpn-page-title') : null;
            if (probe) {
                var resolved = parseFloat(getComputedStyle(probe).scrollMarginTop);
                if (resolved > 0) return resolved;
            }
        }
        // A document that could not resolve the margin (an odd cascade, a browser that
        // drops the rule) falls back to the chrome a landing has to clear rather than to
        // zero, so nothing is ever placed at the very top where the bar would cover it.
        return vpnTopChromeHeight();
    }

    // vpnCurrentSection answers which section the reader is looking at.
    //
    // The primary rule is the last section whose top edge has passed the landing line,
    // measured from the VIEWPORT rather than from the rail. The rail is in the page: on
    // an unscrolled page its bottom edge is where the line is, and once the page
    // scrolls it leaves with the content, so a line derived from it would drift
    // downward off the top of the viewport and eventually name no section at all.
    //
    // That rule alone cannot mark a SHORT last section. A jump to the final section
    // scrolls to the end of the document, so a section whose body is taller than the
    // remaining scroll sits with its heading far below the line; the reader is in it,
    // and the rail would still name its predecessor. So the scroll end is its own
    // case: when the document cannot scroll any further, the last section is current.
    function vpnCurrentSection() {
        var sections = ['overview', 'backends', 'diagnostics'];
        var line = vpnLandingLine() + 1;
        var atEnd = false;
        if (typeof window !== 'undefined' && typeof window.scrollY === 'number' &&
            typeof window.innerHeight === 'number' && document.documentElement) {
            var maxScroll = document.documentElement.scrollHeight - window.innerHeight;
            atEnd = maxScroll > 0 && window.scrollY >= maxScroll - 2;
        }
        var current = sections[0];
        for (var i = 0; i < sections.length; i++) {
            var el = sectionElement(sections[i]);
            if (!el || typeof el.getBoundingClientRect !== 'function') continue;
            var rect = el.getBoundingClientRect();
            if (!rect) continue;
            if (rect.top <= line) {
                current = sections[i];
                continue;
            }
            // The section's body is what occupies the band under the rail: its top is
            // at the line while the next section has not started.
            if (rect.top <= line + 8) current = sections[i];
        }
        if (atEnd) current = sections[sections.length - 1];
        return current;
    }

    // vpnMarkSection writes aria-current on the one link whose section is in view and
    // removes it from the others. It is a comparison, not a toggle, so running it
    // twice changes nothing; it never touches the URL or focus.
    function vpnMarkSection() {
        var rail = byId('vpnSubnav');
        if (!rail) return null;
        var current = vpnCurrentSection();
        var links = rail.querySelectorAll('.settings-subnav-link');
        for (var i = 0; i < links.length; i++) {
            var link = links[i];
            if (link.getAttribute('href') === '#' + current) link.setAttribute('aria-current', 'true');
            else link.removeAttribute('aria-current');
        }
        railMarked = true;
        return current;
    }

    // ---- Activation ----------------------------------------------------------

    // vpnSectionElementFor finds the element that CARRIES a section's activation
    // metadata. It is the same element whose data-vpn-section names the section, so
    // an observer, a focus target and a declared module list all read one node. The
    // heading is a different element: it is the landing destination, not the surface.
    function vpnSectionElementFor(section) {
        if (typeof document === 'undefined') return null;
        // The boot already knows the surfaces it observes; falling back to a query keeps
        // this usable when a section is mounted without having been observed.
        for (var i = 0; i < observedSurfaces.length; i++) {
            var candidate = observedSurfaces[i].el;
            if (candidate && candidate.getAttribute && candidate.getAttribute('data-vpn-section') === section) {
                return candidate;
            }
        }
        if (typeof document.querySelectorAll !== 'function') return null;
        var candidates = document.querySelectorAll('[data-vpn-section]');
        for (var j = 0; j < candidates.length; j++) {
            if (candidates[j].getAttribute('data-vpn-section') === section) return candidates[j];
        }
        return null;
    }

    // vpnMountSection loads a section's controllers and starts them once. A second
    // jump, a second fragment or a re-entry returns the existing work instead of
    // binding a second listener or starting a second poll over the same elements.
    function vpnMountSection(section) {
        if (section !== 'backends' && section !== 'diagnostics') return Promise.resolve();
        if (mounting[section]) return mounting[section];
        var surface = vpnSectionElementFor(section);
        var modules = vpnDeclaredModules(surface);
        var activation = vpnLoadModules(modules).then(function () {
            if (modules.length && !vpnModulesReady(modules)) {
                // The controllers never arrived, so nothing can be started: the stream
                // would poll an endpoint no renderer consumes. The activation is
                // released so a later arrival retries instead of finding the section
                // permanently (and silently) marked active.
                mounting[section] = null;
                return false;
            }
            mounted[section] = true;
            if (section === 'backends') {
                if (typeof vpnInventoryArrivalBegan === 'function') vpnInventoryArrivalBegan(liveArrival);
                if (problemInspectGrant && typeof vpnInventoryAdoptProblemGrant === 'function') vpnInventoryAdoptProblemGrant(problemInspectGrant, liveArrival);
            }
            var started = section === 'backends' ? vpnStartBackends() : vpnStartDiagnostics();
            // The controllers (and, for diagnostics, its sessions stream) have just
            // become available: the Active problems activation owner settles any
            // accepted intent that was waiting for this destination.
            if (typeof vpnProblemActivationSettle === 'function') vpnProblemActivationSettle();
            return started;
        });
        mounting[section] = activation;
        return activation;
    }

    function vpnStartBackends() {
        if (backendPollStarted) return Promise.resolve();
        backendPollStarted = true;
        // The server names the rows are enriched with are read once, not on every
        // tick; the add dialog refreshes that list itself when it opens.
        if (typeof API !== 'undefined' && typeof API.get === 'function') {
            API.get('/api/servers').then(function (servers) {
                if (Array.isArray(servers) && typeof vpnCachedServers !== 'undefined') vpnCachedServers = servers;
            }).catch(function () {});
        }
        if (typeof NexusTelemetry !== 'undefined' && typeof NexusTelemetry.poll === 'function') {
            NexusTelemetry.poll('vpn-backends', async function () {
                await vpnLoadBackends();
            }, 5000);
        }
        return Promise.resolve();
    }

    function vpnStartDiagnostics() {
        if (sessionPollStarted) return Promise.resolve();
        sessionPollStarted = true;
        if (typeof NexusTelemetry !== 'undefined' && typeof NexusTelemetry.poll === 'function') {
            // Sessions are the only read this section adds; the forwarder health it
            // renders comes from the Overview's status sample. This stream is also
            // the only sessions consumer, so one request per cadence serves every
            // surface that shows the table.
            NexusTelemetry.poll('vpn-sessions', async function () {
                await vpnLoadSessions();
                vpnRenderSessionsFromCache();
            }, 5000);
        }
        return Promise.resolve();
    }

    // vpnActivateAdvanced loads the module the Advanced Diagnostics panel declares
    // and nothing else. The panel is closed on ordinary arrival, so its chart module
    // is not requested until the operator (or a deep link) actually opens it.
    function vpnActivateAdvanced() {
        var panel = byId('vpn-diagnostics');
        return vpnLoadModules(vpnDeclaredModules(panel));
    }

    // ---- The single status tick ---------------------------------------------

    // vpnTickOnce is one pass of the page's shared measurement: the Overview load
    // reads the status and the configuration, and the same status object paints the
    // health headline immediately.
    //
    // The status read has a monotonic token, and health authority follows that token
    // rather than the paint alone: the outcome of the read is reported to the owner
    // BEFORE the independent configuration request (so a refusal revokes authority at
    // once and a usable sample stages its exact rows), and the token is committed only
    // after the WHOLE fresh health paint has run - which includes the sessions table
    // the same render repaints. No delivery can therefore act on rows the paint is
    // about to replace, and a sample that never painted never authorises anything.
    //
    // The sessions read is deliberately NOT awaited here. It belongs to the sessions
    // stream, which renders its own table when it completes; awaiting it made the
    // health headline and the whole tick wait on another section's request, so a
    // slow or failing sessions read froze the essential picture.
    async function vpnTickOnce() {
        var ticket = { onStatusOutcome: reportStatusOutcome };
        var status = null;
        try {
            status = await vpnLoadOverview(ticket);
        } catch (_) {
            status = null;
        }
        // A newer read took the page while this one was waiting: painting this older
        // sample would republish what the newer read replaced.
        if (ticket.superseded) return null;
        var painted = false;
        if (typeof vpnRenderForwarderHealth === 'function') {
            vpnRenderForwarderHealth(status);
            painted = true;
        }
        if (painted && typeof vpnProblemCommitStatusPaint === 'function') {
            vpnProblemCommitStatusPaint(ticket.seq, status);
        }
        releaseFirstTickWaiters();
        return status;
    }

    function reportStatusOutcome(seq, status) {
        if (typeof vpnProblemStageStatusSample === 'function') vpnProblemStageStatusSample(seq, status);
    }

    // releaseFirstTickWaiters unblocks the pending landing. It runs once per page:
    // a later tick never re-lands, so polling cannot move the reader.
    function releaseFirstTickWaiters() {
        var pending = firstTickWaiters;
        firstTickWaiters = [];
        for (var i = 0; i < pending.length; i++) pending[i]();
    }

    function awaitFirstTick() {
        if (firstLandingDone) return Promise.resolve();
        return new Promise(function (resolve) {
            firstTickWaiters.push(resolve);
            // A tick that never completes must not strand the page: the timeout lands
            // anyway, with whatever the document shows.
            if (typeof window !== 'undefined' && typeof window.setTimeout === 'function') {
                window.setTimeout(resolve, 4000);
            }
        });
    }

    function vpnStartStatusPoll() {
        if (statusPollStarted) return;
        statusPollStarted = true;
        if (typeof NexusTelemetry !== 'undefined' && typeof NexusTelemetry.poll === 'function') {
            NexusTelemetry.poll('vpn-overview', function () {
                return vpnTickOnce();
            }, 5000);
        }
    }

    // ---- Arrival identity ----------------------------------------------------

    // Every explicit arrival at a section takes a NEW identity before its first wait.
    // An asynchronous continuation compares itself with the live arrival before it
    // reveals, filters, focuses or announces anything, so a slow module load or a
    // slow read can never let an abandoned arrival act on the reader's newer position.
    // The inventory owner learns about succession from the same call.
    var arrivalSeq = 0;
    var liveArrival = 0;
    // A backend problem Inspect travels inside this document as a typed grant: memory
    // only, bound to the originating press and arrival, adopted by the inventory
    // owner. It is a prepared transfer, never a storage slot or a fragment.
    var problemInspectGrant = null;

    function vpnCurrentArrival() {
        return liveArrival;
    }

    function vpnBeginArrival(kind) {
        arrivalSeq++;
        liveArrival = arrivalSeq;
        problemInspectGrant = null;
        if (typeof vpnInventoryArrivalBegan === 'function') vpnInventoryArrivalBegan(liveArrival);
        // A newer arrival supersedes a problem press that has not landed yet.
        if (typeof vpnProblemArrivalBegan === 'function') vpnProblemArrivalBegan(liveArrival);
        return liveArrival;
    }

    // A real accepted problem press is an explicit arrival of its own: it supersedes
    // an older ordinary landing still waiting for modules, while keeping itself.
    function vpnBeginProblemPressArrival() {
        arrivalSeq++;
        liveArrival = arrivalSeq;
        problemInspectGrant = null;
        if (typeof vpnInventoryArrivalBegan === 'function') vpnInventoryArrivalBegan(liveArrival);
        return liveArrival;
    }

    function vpnArrivalCurrent(id) {
        return !!id && id === liveArrival;
    }

    // vpnTransferProblemInspect receives a typed grant from the problem owner and
    // hands it to the inventory section; starting the load is preparation, not a
    // landing or a published destination.
    function vpnTransferProblemInspect(grant) {
        if (!grant || !grant.tunnelId) return false;
        if (grant.arrival && grant.arrival !== liveArrival) return false;
        problemInspectGrant = grant;
        if (mounted.backends && typeof vpnInventoryAdoptProblemGrant === 'function') {
            if (typeof vpnInventoryArrivalBegan === 'function') vpnInventoryArrivalBegan(liveArrival);
            vpnInventoryAdoptProblemGrant(grant, liveArrival);
            if (typeof vpnInventoryReadForInspect === 'function') vpnInventoryReadForInspect();
            return true;
        }
        vpnMountSection('backends');
        return true;
    }

    function vpnProblemInspectGrantConsumed(seq) {
        if (problemInspectGrant && (problemInspectGrant.pressSeq || 0) === (seq || 0)) problemInspectGrant = null;
    }

    // vpnPublishBackendsHash is the ONE canonical fragment writer for a completed
    // Backends outcome. It runs after the terminal DOM effect, adds a single entry
    // only when the address is not canonical, and never moves focus or navigates.
    function vpnPublishBackendsHash() {
        if (typeof window === 'undefined' || !window.history || typeof window.history.pushState !== 'function') return false;
        var loc = vpnLocation();
        if (!loc) return false;
        if (loc.hash === '#backends') return true;
        var url = (loc.pathname || '') + (loc.search || '') + '#backends';
        try {
            window.history.pushState(window.history.state, '', url);
            return true;
        } catch (_) {
            return false;
        }
    }

    // A document the reader leaves ends its arrival's grants: a page restored from
    // the Back/Forward cache keeps its JS state, so nothing may resume from it. The
    // generation advances even when the lazy inventory owner never loaded.
    function vpnEndArrival() {
        arrivalSeq++;
        liveArrival = arrivalSeq;
        problemInspectGrant = null;
        if (typeof vpnInventoryCancelInspect === 'function') vpnInventoryCancelInspect();
        if (typeof vpnProblemCancelAll === 'function') vpnProblemCancelAll();
    }

    // ---- Landing -------------------------------------------------------------

    // vpnRevealAncestors opens every disclosure between the target and the page.
    // The Advanced Diagnostics panel is opened through its own setter, so the entry
    // button's aria-expanded and the panel's visibility cannot disagree.
    function vpnRevealAncestors(el) {
        if (!el) return;
        var panel = byId('vpn-diagnostics');
        if (panel && typeof panel.contains === 'function' && panel.contains(el) &&
            typeof vpnSetDiagnosticsOpen === 'function') {
            vpnSetDiagnosticsOpen(true, null);
        }
        var node = el.parentElement;
        while (node && node !== document.body) {
            if (node.tagName && String(node.tagName).toLowerCase() === 'details') node.open = true;
            node = node.parentElement;
        }
    }

    // vpnLandOn resolves where a landing should put the reader for one id, opening
    // the disclosures it needs. It returns the focused node, or null when the
    // document has no such target.
    function vpnLandOn(id) {
        var el = byId(id);
        if (!el) return null;
        vpnRevealAncestors(el);
        var target = el;
        if (typeof vpnIsFocusable === 'function' && !vpnIsFocusable(el)) {
            target = (typeof vpnNearestHeading === 'function') ? vpnNearestHeading(el, null) : el;
        }
        if (typeof vpnScrollToTarget === 'function') vpnScrollToTarget(el);
        if (typeof vpnFocusIfFocusable === 'function') vpnFocusIfFocusable(target);
        return target;
    }

    // vpnLandOnInspect honours a one-shot Inspect arrival. The fragment names a
    // navigation identity rather than a node, so only a completed successful
    // inventory read can say whether the named backend is there: the section is
    // mounted, the inventory is read, and the landing that consumes the request runs
    // from that read. A fragment whose request is gone (a reload, a bookmark, Back)
    // leaves the reader on the inventory heading.
    //
    // The request is claimed HERE, synchronously, while the fragment still names it:
    // the inventory controller is a deferred module, and another arrival started
    // while it loads may replace both the fragment and the stored nonce. Claiming
    // later would consume the successor's request - or leave this one reusable.
    async function vpnLandOnInspect(arrival) {
        var id = arrival || vpnBeginArrival(LANDING_FRAGMENT);
        var tunnelId = (typeof vpnConsumeBackendHandoff === 'function') ? vpnConsumeBackendHandoff() : null;
        await vpnMountSection('backends');
        if (!vpnArrivalCurrent(id)) return null;
        if (typeof vpnInventoryHoldInspect === 'function') vpnInventoryHoldInspect(id, tunnelId, null);
        if (typeof vpnLoadBackends !== 'function') return null;
        await vpnLoadBackends();
        return 'inspect';
    }

    // vpnLandOnFragment mounts the owning section, then lands on the resolver's
    // canonical target. A section id (the rail's own href) lands on the section
    // heading even though the section element itself is not focusable.
    async function vpnLandOnFragment(hash, source) {
        var arrival = vpnBeginArrival(LANDING_FRAGMENT);
        if (typeof vpnIsInspectFragment === 'function' && vpnIsInspectFragment(hash)) {
            return vpnLandOnInspect(arrival);
        }
        if (typeof vpnResolveFragment !== 'function') return null;
        var resolved = vpnResolveFragment(hash);
        if (!resolved) return null;
        await vpnMountSection(resolved.section);
        // The reader moved on while the section's controllers were loading: the newer
        // arrival owns the position, and this one focuses nothing.
        if (!vpnArrivalCurrent(arrival)) return null;

        // Each section's own landing function owns the details only it knows: the
        // configuration reveal and the dialog-opener canonicalisation for Overview,
        // the table reveal for Backends, the panel and fold reveal for Diagnostics.
        // The CANONICAL target travels with the call: a legacy id whose node this
        // document no longer has still lands where the id means, instead of being
        // looked up by its removed raw id.
        if (resolved.section === 'backends' && typeof vpnApplyBackendsLanding === 'function') {
            vpnApplyBackendsLanding(resolved.target);
            vpnMarkSection();
            return resolved.target;
        }
        if (resolved.section === 'diagnostics' && typeof vpnApplyDiagnosticsAnchor === 'function') {
            vpnApplyDiagnosticsAnchor(resolved.target);
            vpnMarkSection();
            return resolved.target;
        }
        if (resolved.section === 'overview' && typeof vpnLandOverviewAnchor === 'function') {
            vpnLandOverviewAnchor(resolved.target);
            vpnMarkSection();
            return resolved.target;
        }
        vpnLandOn(resolved.target);
        vpnMarkSection();
        return resolved.target;
    }

    // vpnLandOnSection is the rail's own landing: the section heading is the
    // destination, because "show me Backends" means the top of Backends.
    async function vpnLandOnSection(section) {
        var arrival = vpnBeginArrival(LANDING_CLICK);
        await vpnMountSection(section);
        if (!vpnArrivalCurrent(arrival)) return null;
        var headingId = (typeof vpnSectionHeadingId === 'function')
            ? vpnSectionHeadingId(section)
            : section;
        var target = vpnLandOn(headingId);
        if (!target) vpnLandOn(section);
        vpnMarkSection();
        return headingId;
    }

    // ---- Legacy child routes -------------------------------------------------

    // vpnConsumeSectionMarker reads the transient marker a retired child route left
    // behind and rewrites the address bar to the canonical fragment. The marker is
    // consumed with replaceState, so a refresh, a bookmark or Back never carries it
    // again and the reader keeps a shareable /vpn#… URL.
    function vpnConsumeSectionMarker() {
        var loc = vpnLocation();
        if (!loc || !window.history) return null;
        var section = (typeof vpnSectionFromMarker === 'function')
            ? vpnSectionFromMarker(loc.search)
            : null;
        if (!section) return null;
        var hash = loc.hash || '';
        var resolved = (typeof vpnResolveFragment === 'function') ? vpnResolveFragment(hash) : null;
        var canonical = '#' + (resolved ? resolved.target : (hash.length > 1 ? hash.slice(1) : section));
        var search = loc.search.replace(/[?&]section=[A-Za-z]+/, '').replace(/^&/, '');
        if (search === '?') search = '';
        window.history.replaceState(window.history.state, '', loc.pathname + search + canonical);
        return { section: section, hash: canonical };
    }

    // ---- Wiring --------------------------------------------------------------

    function vpnBindRail() {
        var rail = byId('vpnSubnav');
        if (!rail) return;
        on(rail, 'click', function (event) {
            var link = event.target && event.target.closest
                ? event.target.closest('.settings-subnav-link')
                : null;
            if (!link) return;
            var href = link.getAttribute('href') || '';
            if (href.charAt(0) !== '#') return;
            // The browser follows the anchor, so the URL and the jump stay the
            // browser's; this adds the section mount and the focus handoff an
            // anchor cannot do by itself. Selecting the current section after
            // scrolling away lands again rather than doing nothing.
            event.preventDefault();
            var section = href.slice(1);
            if (window.history && typeof window.history.pushState === 'function') {
                window.history.pushState(window.history.state, '', href);
            }
            vpnLandOnSection(section);
        });
    }

    function vpnBindScrollMarker() {
        var scheduled = false;
        on(window, 'scroll', function () {
            if (scheduled) return;
            scheduled = true;
            var run = function () {
                scheduled = false;
                vpnMarkSection();
            };
            if (typeof window.requestAnimationFrame === 'function') window.requestAnimationFrame(run);
            else window.setTimeout(run, 16);
        }, { passive: true });
        // A resize can cross the width where the shell's top bar appears, which changes
        // the landing line the marker compares against. Nothing else has to be
        // re-measured: the clearance is a stylesheet value, not a rectangle.
        on(window, 'resize', vpnMarkSection);
    }

    // One history step is one arrival. A traversal that changes the fragment fires
    // BOTH popstate and hashchange for that single step, while a traversal between two
    // entries that display the SAME fragment fires popstate alone - so the pair is
    // coalesced and a popstate always advances, even at an unchanged URL. A hashchange
    // with no traversal behind it (an anchor, an explicit assignment) is its own
    // arrival. A navigation to a fragment this document does not know still ends the
    // previous arrival's ownership; it never focuses an unknown target.
    var handledTraversalHref = null;

    function vpnRunHistoryLanding() {
        vpnConsumeSectionMarker();
        var hash = (vpnLocation() && vpnLocation().hash) || '';
        if (!hash || hash.length < 2) {
            vpnBeginArrival(LANDING_FRAGMENT);
            vpnMarkSection();
            return;
        }
        vpnLandOnFragment(hash, LANDING_FRAGMENT);
    }

    function vpnBindHashChange() {
        on(window, 'popstate', function () {
            handledTraversalHref = vpnLocation() ? vpnLocation().href : '';
            vpnRunHistoryLanding();
        });
        on(window, 'hashchange', function () {
            var href = vpnLocation() ? vpnLocation().href : '';
            if (handledTraversalHref !== null && handledTraversalHref === href) {
                handledTraversalHref = null;
                return;
            }
            handledTraversalHref = null;
            vpnRunHistoryLanding();
        });
        // Leaving the document ends its arrival's grants: a page restored from the
        // Back/Forward cache keeps its JS state, unlike a fresh load.
        on(window, 'pagehide', vpnEndArrival);
        on(window, 'pageshow', function (event) {
            if (event && event.persisted) vpnEndArrival();
        });
    }

    // vpnActiveSection activates the section a node belongs to. Focus and press
    // activation go through the SAME idempotent mount a jump uses, so a keyboard
    // reader tabbing into the inventory gets real rows rather than a control that
    // answers a press with nothing.
    function vpnActiveSection(node) {
        if (!node || typeof node.closest !== 'function') return null;
        var surface = node.closest('[data-vpn-section]');
        if (!surface || typeof surface.getAttribute !== 'function') return null;
        var section = surface.getAttribute('data-vpn-section');
        if (!section) return null;
        vpnMountSection(section);
        return section;
    }

    // vpnBindEarlyActivation activates a section as soon as the reader reaches it
    // without scrolling into range: focus or a press that lands inside a section is
    // an arrival at that section, whether or not the observer has fired yet.
    //
    // A press that arrives while its section's controllers are still being fetched
    // would otherwise be answered by nobody - the control looks live and does
    // nothing. It is replayed ONCE the module that owns it is present, through the
    // element's own click, so the action runs exactly as the reader asked.
    function vpnBindEarlyActivation() {
        on(document, 'focusin', function (event) {
            vpnActiveSection(event.target);
        });
        on(document, 'click', function (event) {
            var control = event.target && event.target.closest
                ? event.target.closest('[data-action]')
                : null;
            if (!control) return;
            // Active problems carry their activation in the health-problems owner
            // by stable issue identity, and the owner asks for this section's
            // controllers itself. Replaying the pressed node here would queue a
            // second activation - one the owner already survives across refresh.
            var actionName = control.getAttribute ? control.getAttribute('data-action') : null;
            if (actionName === 'vpn-issue-inspect') return;
            var surface = control.closest ? control.closest('[data-vpn-section]') : null;
            if (!surface || typeof surface.getAttribute !== 'function') return;
            var section = surface.getAttribute('data-vpn-section');
            if (!section || mounted[section]) return;
            // Only a press whose handler is genuinely ABSENT is replayed. A section whose
            // controllers are already evaluated handles the press itself, and replaying
            // would run its action twice.
            var replay = !vpnModulesReady(vpnDeclaredModules(surface));
            vpnMountSection(section).then(function () {
                if (!replay) return;
                if (!control.isConnected) return;
                if (typeof control.click === 'function') control.click();
            });
        }, true);
    }

    // vpnObserveSections starts a section's controllers when its surface comes near
    // the viewport. It observes the element that CARRIES the section metadata and
    // reads the section name from that same element: observing a heading that
    // carries no attribute is how the inventory stayed on its loading row. The
    // observer never lands or focuses; only a jump, a fragment or an Inspect does.
    function vpnObserveSections() {
        if (typeof IntersectionObserver !== 'function') {
            // Without an observer there is no cheap "is it near" test, so the two
            // sections start with the page rather than leaving their controls dead.
            vpnMountSection('backends');
            vpnMountSection('diagnostics');
            return;
        }
        var observer = new IntersectionObserver(function (entries) {
            for (var i = 0; i < entries.length; i++) {
                if (!entries[i].isIntersecting) continue;
                var el = entries[i].target;
                var section = el.getAttribute ? el.getAttribute('data-vpn-section') : null;
                if (!section) continue;
                vpnMountSection(section);
                observer.unobserve(el);
            }
        }, { rootMargin: '300px 0px 300px 0px' });
        var surfaces = (typeof document.querySelectorAll === 'function')
            ? document.querySelectorAll('[data-vpn-section]')
            : [];
        for (var i = 0; i < surfaces.length; i++) {
            observedSurfaces.push({ el: surfaces[i] });
            observer.observe(surfaces[i]);
        }
    }

    async function vpnBoot() {
        if (typeof vpnBindSharedActions === 'function') vpnBindSharedActions();
        vpnBindRail();
        vpnBindScrollMarker();
        vpnBindHashChange();
        vpnBindEarlyActivation();

        // A retired child route's marker is consumed before anything reads the
        // fragment, so this arrival has exactly one destination.
        var marker = vpnConsumeSectionMarker();

        vpnStartStatusPoll();
        vpnObserveSections();
        vpnMarkSection();

        var hash = (vpnLocation() && vpnLocation().hash) || '';
        var wanted = marker ? marker.hash : (hash && hash.length > 1 ? hash : '');
        if (wanted) {
            // The boot's own arrival is recorded before it waits: an explicit landing
            // the reader made while the first tick was pending owns the position, and
            // this captured fragment must not focus over it.
            var bootArrival = vpnBeginArrival(LANDING_FRAGMENT);
            await awaitFirstTick();
            if (vpnArrivalCurrent(bootArrival) && !firstLandingDone) {
                firstLandingDone = true;
                await vpnLandOnFragment(wanted, LANDING_FRAGMENT);
            }
        }
        // The first tick lands nothing on its own: the landing above runs once and
        // no later tick moves the reader.
        vpnMarkSection();
    }

    if (typeof window !== 'undefined') {
        window.vpnBoot = vpnBoot;
        window.vpnMountSection = vpnMountSection;
        window.vpnLoadModules = vpnLoadModules;
        window.vpnLoadModule = vpnLoadModule;
        window.vpnModulesReady = vpnModulesReady;
        window.vpnDeclaredModules = vpnDeclaredModules;
        window.vpnActivateAdvanced = vpnActivateAdvanced;
        window.vpnSectionElementFor = vpnSectionElementFor;
        window.vpnLandOnSection = vpnLandOnSection;
        window.vpnLandOnFragment = vpnLandOnFragment;
        window.vpnMarkSection = vpnMarkSection;
        window.vpnCurrentSection = vpnCurrentSection;
        window.vpnConsumeSectionMarker = vpnConsumeSectionMarker;
        window.vpnTickOnce = vpnTickOnce;
        window.vpnLandingLine = vpnLandingLine;
        window.vpnCurrentArrival = vpnCurrentArrival;
        window.vpnBeginProblemPressArrival = vpnBeginProblemPressArrival;
        window.vpnTransferProblemInspect = vpnTransferProblemInspect;
        window.vpnProblemInspectGrantConsumed = vpnProblemInspectGrantConsumed;
        window.vpnPublishBackendsHash = vpnPublishBackendsHash;
        // Read by the tests and by the section controllers that need to know whether
        // this document has already mounted their peers.
        window.vpnSectionsMounted = mounted;
        window.vpnRailMarked = function () { return railMarked; };
    }

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            on(document, 'DOMContentLoaded', function () { vpnBoot(); });
        } else {
            vpnBoot();
        }
    }
})();
