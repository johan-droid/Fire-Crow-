import { useState } from 'react';
import {
  ArrowRight,
  Check,
  KeyRound,
  Menu,
  PackageSearch,
  ScanSearch,
  X,
  Workflow,
  ShieldCheck,
  Container,
} from 'lucide-react';
import { BrandMark } from './BrandMark';
import { NextLabSymbol } from './landing/components/BrandLogos';
import './landing/site/landing-site.css';

export interface LandingPageUser {
  user_id?: string;
  username: string;
  email: string | null;
  credit_balance?: number;
}

export type UserProfile = LandingPageUser;

export interface LandingPageProps {
  user?: LandingPageUser | null;
  onNavigateLogin: () => void;
  onNavigateConsole?: () => void;
  onInitiateCheckout?: (amount: number, packageName: string) => Promise<void> | void;
}

const REPO_URL = 'https://github.com/johan-droid/Fire-Crow-';

const NAV = [
  { href: '#checks', label: 'What we check' },
  { href: '#how-it-works', label: 'How it works' },
  { href: '#guarantees', label: 'Guarantees' },
];

const CHECKS = [
  {
    tool: 'Native',
    title: 'Source and configuration checks',
    body: 'Bounded in-process checks for common source patterns, exposed secrets, and repository configuration.',
    icon: ShieldCheck,
  },
  {
    tool: 'CI/CD',
    title: 'Workflow configuration',
    body: 'GitHub Actions workflow and Dockerfile settings that can weaken a build or deployment pipeline.',
    icon: Workflow,
  },
  {
    tool: 'Gitleaks',
    title: 'Leaked secrets',
    body: 'API keys, tokens, passwords, and certificates committed to your repository.',
    icon: KeyRound,
  },
  {
    tool: 'Semgrep',
    title: 'Risky code patterns',
    body: 'Injection paths, unsafe calls, and common security mistakes in your source.',
    icon: ScanSearch,
  },
  {
    tool: 'OSV',
    title: 'Known dependency vulnerabilities',
    body: 'Published vulnerabilities in the packages your project depends on.',
    icon: PackageSearch,
  },
  {
    tool: 'Trivy',
    title: 'Filesystem vulnerability and configuration checks',
    body: 'Supported dependency, secret, and misconfiguration findings from a repository filesystem scan.',
    icon: Container,
  },
];

const GUARANTEES = [
  {
    title: 'Your code is deleted after the run.',
    body: 'Each scan gets a read-only copy in a disposable sandbox. The copy is discarded when the audit finishes.',
  },
  {
    title: 'The score comes from findings only.',
    body: 'The same findings always produce the same score. No AI model is required to detect, rank, or score anything.',
  },
  {
    title: 'A failed scan says so.',
    body: 'If a scanner times out or is unavailable, the report is marked partial. It is never shown as clean.',
  },
];

/**
 * Shown only to signed-out visitors. On the free-tier preview a cold backend
 * takes tens of seconds to answer, and native scanning has a smaller isolation
 * boundary than container mode. Saying so up front is the honest alternative to
 * a spinner that looks like a hang or a fake result.
 */
const DEMO_NOTE = {
  tag: 'Preview environment',
  body: 'The API may take up to a minute to wake on the first request. The console shows the live execution mode, including a reduced-isolation warning when native scanning is used.',
};

export default function LandingPage({ user, onNavigateLogin, onNavigateConsole }: LandingPageProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const primary = user && onNavigateConsole ? onNavigateConsole : onNavigateLogin;
  const primaryLabel = user ? 'Open console' : 'Start an audit';

  return (
    <div className="lp" id="top">
      <a href="#main" className="lp-skip">Skip to main content</a>

      <header className="lp-nav" onKeyDown={(event) => {
        if (event.key === 'Escape') setMobileNavOpen(false);
      }}>
        <div className="lp-wrap lp-nav-inner">
          <a href="#top" className="lp-brand" aria-label="Fire Crow home">
            <BrandMark />
            <span>Fire Crow</span>
            <small className="lp-brand-parent"><NextLabSymbol size={13} />by Next Lab</small>
          </a>
          <nav id="lp-primary-nav" className={`lp-nav-links${mobileNavOpen ? ' is-open' : ''}`} aria-label="Main">
            {NAV.map((n) => (
              <a key={n.href} href={n.href} onClick={() => setMobileNavOpen(false)}>{n.label}</a>
            ))}
            <a href={REPO_URL} target="_blank" rel="noreferrer" onClick={() => setMobileNavOpen(false)}>GitHub</a>
          </nav>
          <div className="lp-nav-actions">
            <button
              type="button"
              className="lp-menu-toggle"
              aria-label={mobileNavOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-controls="lp-primary-nav"
              aria-expanded={mobileNavOpen}
              onClick={() => setMobileNavOpen((open) => !open)}
            >
              {mobileNavOpen ? <X size={19} aria-hidden="true" /> : <Menu size={19} aria-hidden="true" />}
            </button>
            <button type="button" className="lp-btn lp-btn-primary lp-btn-sm" onClick={primary}>
              {user ? 'Open console' : 'Sign in'}
            </button>
          </div>
        </div>
      </header>

      <main id="main" tabIndex={-1}>
        <section className="lp-hero">
          <div className="lp-wrap lp-hero-inner">
            <p className="lp-eyebrow">
              <span className="lp-eyebrow-dot" aria-hidden="true" />
              Repository security audits
            </p>
            <h1>Find security issues before they ship.</h1>
            <p className="lp-lede">
              Fire Crow runs a deployment-dependent scanner suite against your GitHub repository
              and records what actually ran in one verifiable report.
            </p>
            <div className="lp-cta-row">
              <button type="button" className="lp-btn lp-btn-primary lp-btn-lg" onClick={primary}>
                {primaryLabel}
                <ArrowRight size={17} aria-hidden="true" />
              </button>
              <a href="#checks" className="lp-btn lp-btn-secondary lp-btn-lg">See what we check</a>
            </div>
            {!user && (
              <p className="lp-demo-note" role="note">
                <strong>{DEMO_NOTE.tag}</strong> — {DEMO_NOTE.body}
              </p>
            )}
          </div>
        </section>

        <section id="checks" className="lp-section">
          <div className="lp-wrap">
            <div className="lp-section-head">
              <p className="lp-kicker">What we check</p>
              <h2>Six scanner adapters. Coverage shown per audit.</h2>
              <p>The backend records which checks ran, completed, or were skipped or unavailable for each repository snapshot.</p>
            </div>
            <div className="lp-check-grid">
              {CHECKS.map((check) => {
                const Icon = check.icon;
                return (
                  <article key={check.tool} className="lp-glass lp-check-card">
                    <div className="lp-check-top">
                      <span className="lp-icon" aria-hidden="true"><Icon size={18} /></span>
                      <span className="lp-tool">{check.tool}</span>
                    </div>
                    <h3>{check.title}</h3>
                    <p>{check.body}</p>
                  </article>
                );
              })}
            </div>
            <p className="lp-export-note">Deployments may not have every scanner available. Audit details show actual scanner outcomes and incomplete coverage. Exports include SARIF, JSON, Markdown, HTML, and CycloneDX SBOM.</p>
          </div>
        </section>

        <section id="how-it-works" className="lp-section">
          <div className="lp-wrap">
            <div className="lp-section-head">
              <p className="lp-kicker">Workflow</p>
              <h2>From repository to report.</h2>
              <p>Connect a repository, follow the scan, then inspect evidence and remediation.</p>
            </div>
            <ol className="lp-steps">
              <li className="lp-step">
                <span className="lp-step-number" aria-hidden="true">01</span>
                <h3>Connect a repository</h3>
                <p>Sign in with GitHub and authorize repositories through the Fire Crow GitHub App, or submit a public repository URL.</p>
              </li>
              <li className="lp-step">
                <span className="lp-step-number" aria-hidden="true">02</span>
                <h3>Follow the scan</h3>
                <p>See the queued and running state, scanner activity, and any unavailable or failed checks as the audit proceeds.</p>
              </li>
              <li className="lp-step">
                <span className="lp-step-number" aria-hidden="true">03</span>
                <h3>Review the report</h3>
                <p>Inspect findings with their source, affected location, evidence, and remediation guidance, then export the report.</p>
              </li>
            </ol>
          </div>
        </section>

        <section id="guarantees" className="lp-section">
          <div className="lp-wrap lp-guarantee-layout">
            <div className="lp-section-head lp-section-head-left">
              <p className="lp-kicker">Guarantees</p>
              <h2>Security results you can trust.</h2>
              <p>No inflated scores, no hidden failures, and no code left behind.</p>
            </div>
            <ul className="lp-guarantee-list">
              {GUARANTEES.map((guarantee) => (
                <li key={guarantee.title} className="lp-glass lp-guarantee">
                  <span className="lp-check-mark" aria-hidden="true"><Check size={15} /></span>
                  <div>
                    <h3>{guarantee.title}</h3>
                    <p>{guarantee.body}</p>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section id="access" className="lp-section">
          <div className="lp-wrap">
            <div className="lp-glass lp-cta-card">
              <p className="lp-kicker">Ready when you are</p>
              <h2>Run your first audit.</h2>
              <p>Sign in with GitHub to run your first audit.</p>
              <div className="lp-cta-row">
                <button type="button" className="lp-btn lp-btn-primary lp-btn-lg" onClick={primary}>
                  {primaryLabel}
                  <ArrowRight size={17} aria-hidden="true" />
                </button>
              </div>
              <p className="lp-cta-fine">
                Self-serve billing is paused. For dedicated capacity or a self-hosted runner,{' '}
                <a href={`${REPO_URL}/issues/new`} target="_blank" rel="noreferrer">
                  open a request on GitHub
                </a>.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-wrap lp-footer-inner">
          <span className="lp-footer-brand">
            <NextLabSymbol size={18} />
            Fire Crow <span>by Next Lab</span>
          </span>
          <nav aria-label="Footer">
            {NAV.map((n) => (
              <a key={n.href} href={n.href}>{n.label}</a>
            ))}
            <a href={REPO_URL} target="_blank" rel="noreferrer">GitHub</a>
            <span>MIT licensed</span>
          </nav>
        </div>
      </footer>
    </div>
  );
}
