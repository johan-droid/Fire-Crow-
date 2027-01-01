import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// The mounted landing page (LandingPage.tsx + landing-site.css) is the real
// public surface. These assertions pin the honesty and navigation contract the
// free-tier deployment depends on: no mock audit data, no claim the product
// cannot back, no form that fakes a submission, and no dead nav link.
const cwd = process.cwd();
const page = readFileSync(join(cwd, 'src', 'LandingPage.tsx'), 'utf8');
const css = readFileSync(join(cwd, 'src', 'landing', 'site', 'landing-site.css'), 'utf8');
const loginPage = readFileSync(join(cwd, 'src', 'LoginPage.tsx'), 'utf8');
const loginCss = readFileSync(join(cwd, 'src', 'login-site.css'), 'utf8');

describe('landing navigation covers every section', () => {
  it('every NAV href has a matching section id', () => {
    const hrefs = [...page.matchAll(/href: '(#[a-z]+)'/g)].map((m) => m[1]);
    assert.ok(hrefs.length >= 2, `expected the primary nav, got ${hrefs.join(', ')}`);
    for (const href of hrefs) {
      const id = href.slice(1);
      assert.ok(
        page.includes(`id="${id}"`),
        `nav links to ${href} but no section carries id="${id}"`,
      );
    }
  });

  it('keeps the primary links available through an accessible mobile toggle', () => {
    assert.match(page, /aria-controls="lp-primary-nav"/);
    assert.match(page, /aria-expanded=\{mobileNavOpen\}/);
    assert.match(page, /setMobileNavOpen\(\(open\) => !open\)/);
    assert.match(css, /\.lp-nav-links\.is-open\s*\{\s*display: flex;/);
  });
});

describe('free-tier preview disclosure', () => {
  it('is rendered only for signed-out visitors', () => {
    assert.match(page, /\{!user && \(/, 'disclosure must be gated on signed-out state');
    assert.match(page, /className="lp-demo-note"/, 'disclosure element must exist');
  });

  it('states the wake delay and describes the execution mode honestly', () => {
    assert.match(page, /take up to a minute to wake/i);
    // The preview runs on the free tier: it discloses the execution mode and
    // warns about native mode's reduced isolation rather than claiming scanning
    // is always available or always fully isolated.
    assert.match(page, /reduced-isolation/i);
    assert.doesNotMatch(page, /guaranteed clean|always secure|zero risk/i);
  });

  it('stays visible, not merely decorative CSS', () => {
    assert.match(css, /\.lp-demo-note\s*\{[^}]*color:/, 'must define readable text colour');
  });
});

describe('no sample or mock audit data is shown', () => {
  it('removes the mock ledger and its hardcoded findings', () => {
    assert.ok(
      !existsSync(join(cwd, 'src', 'landing', 'site', 'Ledger.tsx')),
      'mock ledger component must not remain',
    );
    assert.ok(
      !existsSync(join(cwd, 'src', 'landing', 'data', 'landingData.ts')),
      'sample findings data must not remain',
    );
    for (const banned of [
      /acme\/payments-api/i,
      /SAMPLE_FINDINGS/,
      /Replay sample/i,
      /The audit shown is a sample/i,
      /HeroCanvas3D/,
    ]) {
      assert.doesNotMatch(page, banned);
      assert.doesNotMatch(css, banned);
    }
  });

  it('keeps the login security panel free of fake findings', () => {
    assert.doesNotMatch(loginPage, /lg-sample|prototype pollution|package\.json:28/i);
    assert.doesNotMatch(loginCss, /lg-sample/);
  });
});

describe('access request never fakes a submission', () => {
  it('does not claim a request was received', () => {
    assert.doesNotMatch(page, /Request received/i, 'no phantom receipt');
    assert.doesNotMatch(page, /className="lp-sent"/, 'no fake success state');
    assert.doesNotMatch(page, /<form[\s>]/, 'no no-op form pretending to submit');
  });

  it('routes capacity requests to a real destination', () => {
    assert.match(page, /issues\/new/, 'must link to a real request channel');
  });
});

describe('capability claims match the implementation', () => {
  it('names all six canonical scanner adapters', () => {
    for (const scanner of ['Native', 'CI/CD', 'Gitleaks', 'Semgrep', 'OSV', 'Trivy']) {
      assert.ok(page.includes(scanner), `missing real scanner '${scanner}'`);
    }
  });

  it('states the three engineering guarantees in plain language', () => {
    for (const line of [
      'Your code is deleted after the run.',
      'The score comes from findings only.',
      'A failed scan says so.',
    ]) {
      assert.ok(page.includes(line), `missing guarantee: ${line}`);
    }
  });

  it('routes sign-in through GitHub only', () => {
    assert.match(page, /Sign in with GitHub/, 'landing must describe GitHub-only sign-in');
    assert.doesNotMatch(page, /username and password/i, 'no password registration copy');
  });

  it('does not advertise PDF or SOC2 / ISO-27001 alignment', () => {
    // Report formats are SARIF | JSON | Markdown | HTML; no control-framework
    // mapping exists anywhere in the backend.
    for (const src of [page, loginPage, css, loginCss]) {
      for (const banned of [/PDF/i, /SOC\s*2/i, /ISO[\s-]?27001/i]) {
        assert.doesNotMatch(src, banned, `copy must not claim ${banned}`);
      }
    }
  });

  it('describes network isolation accurately (not "airgapped", not "zero egress")', () => {
    // Source scanners run with network blocked; OSV reaches the OSV feed only
    // through a filtering proxy. "Airgapped" overstates that.
    for (const src of [page, loginPage, css, loginCss]) {
      assert.doesNotMatch(src, /airgapped/i);
      assert.doesNotMatch(src, /zero network egress/i);
    }
  });
});

describe('landing surface quality', () => {
  it('keeps a skip link, visible focus, flat surfaces, and reduced-motion support', () => {
    assert.match(page, /className="lp-skip"/);
    assert.match(css, /:focus-visible/);
    assert.doesNotMatch(css, /backdrop-filter:/);
    assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
    assert.match(css, /--lp-accent: var\(--dash-accent\)/);
    assert.match(css, /id="how-it-works"|\.lp-steps/);
  });

  it('uses direct interaction feedback without entrance or scroll animation', () => {
    assert.doesNotMatch(css, /@keyframes lp-rise/);
    assert.doesNotMatch(css, /animation-timeline: view\(\)/);
    assert.match(css, /\.lp-btn,\s*\.lp-nav-links a/);
  });

  it('keeps login surfaces restrained and accessible', () => {
    assert.doesNotMatch(loginCss, /backdrop-filter:/);
    assert.doesNotMatch(loginCss, /@keyframes lg-card-in/);
    assert.match(loginCss, /@media \(max-width: 520px\)/);
    assert.match(loginCss, /var\(--lg-accent\)/);
  });
});
