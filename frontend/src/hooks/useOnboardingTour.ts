/**
 * Product tour hook using driver.js
 * Auto-launches once for new users, persists dismissal in localStorage.
 */
import { useCallback, useEffect, useState } from 'react';

const TOUR_DISMISSED_KEY = 'firecrow-tour-dismissed';
const TOUR_VERSION = 1; // Bump to re-show tour after updates

export interface TourStep {
  element: string;
  popover: {
    title: string;
    description: string;
    side?: 'top' | 'bottom' | 'left' | 'right';
  };
}

const TOUR_STEPS: TourStep[] = [
  {
    element: '[data-tour="sidebar-nav"]',
    popover: {
      title: 'Welcome to Fire Crow',
      description: 'Navigate between Overview, Repositories, Audits, Findings, and Settings using this sidebar. Your security posture is always visible at a glance.',
      side: 'right',
    },
  },
  {
    element: '[data-tour="new-audit-btn"]',
    popover: {
      title: 'Start Your First Audit',
      description: 'Click here to queue a new repository audit. Fire Crow will snapshot the exact commit, run tri-engine scanners, and produce a deterministic security score.',
      side: 'right',
    },
  },
  {
    element: '[data-tour="overview-charts"]',
    popover: {
      title: 'Security Metrics & Trends',
      description: 'Track your audit history, severity distribution, and risk trends over time. All metrics are computed from real scanner findings—zero hallucinations.',
      side: 'bottom',
    },
  },
  {
    element: '[data-tour="findings-graph"]',
    popover: {
      title: 'Interactive Attack Graph',
      description: 'Explore cross-scanner correlations and verified attack paths. Each node represents a finding, package, or entry point with deterministic reachability.',
      side: 'left',
    },
  },
  {
    element: '[data-tour="report-export"]',
    popover: {
      title: 'Export Audit Reports',
      description: 'Download SARIF 2.1.0 for CI integration, JSON for automation, or Markdown for documentation. Every report is cryptographically hashed.',
      side: 'top',
    },
  },
  {
    element: '[data-tour="backend-status"]',
    popover: {
      title: 'Live Engine Status',
      description: 'Monitor scanner health in real-time. Green = healthy, Yellow = waking from cold start, Red = degraded. No false greens under any condition.',
      side: 'bottom',
    },
  },
];

export function useOnboardingTour() {
  const [shouldShow, setShouldShow] = useState(false);
  const [isRunning, setIsRunning] = useState(false);

  useEffect(() => {
    const stored = localStorage.getItem(TOUR_DISMISSED_KEY);
    if (!stored) {
      // First visit - show tour after brief delay
      const timer = setTimeout(() => setShouldShow(true), 800);
      return () => clearTimeout(timer);
    }
    try {
      const parsed = JSON.parse(stored);
      if (parsed.version !== TOUR_VERSION) {
        // New tour version available
        setShouldShow(true);
      }
    } catch {
      // Invalid stored value, show tour
      setShouldShow(true);
    }
  }, []);

  const markDismissed = useCallback(() => {
    localStorage.setItem(TOUR_DISMISSED_KEY, JSON.stringify({ version: TOUR_VERSION, dismissedAt: Date.now() }));
    setIsRunning(false);
  }, []);

  const startTour = useCallback(() => {
    setIsRunning(true);
  }, []);

  const endTour = useCallback((completed: boolean) => {
    markDismissed();
    if (completed) {
      // Optional: track completion analytics
    }
  }, [markDismissed]);

  return {
    shouldShow,
    isRunning,
    startTour,
    endTour,
    steps: TOUR_STEPS,
  };
}
