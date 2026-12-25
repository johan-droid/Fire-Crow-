/**
 * Interactive product tour using driver.js
 * Styled with design tokens for dark-mode consistency.
 */
import { useEffect, useRef } from 'react';
import { driver, type DriveStep } from 'driver.js';
import 'driver.js/dist/driver.css';
import type { TourStep } from '../../hooks/useOnboardingTour';

interface ProductTourProps {
  isRunning: boolean;
  steps: TourStep[];
  onComplete: () => void;
  onDismiss: () => void;
}

// Custom styles injected to match our design system
const TOUR_CUSTOM_CSS = `
.driver-overlay {
  background-color: rgba(0, 0, 0, 0.75) !important;
  backdrop-filter: blur(2px);
}

.driver-popover {
  --driver-popover-bg: var(--dash-elev, #18202c) !important;
  --driver-popover-border: var(--dash-border, #1e2632) !important;
  --driver-popover-title-color: var(--dash-text, #f1f5f9) !important;
  --driver-popover-description-color: var(--dash-text-2, #94a3b8) !important;
  --driver-popover-progress-color: var(--dash-text-3, #64748b) !important;
  background: var(--dash-elev, #18202c) !important;
  border: 1px solid var(--dash-border, #1e2632) !important;
  border-radius: var(--dash-radius, 8px) !important;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.7) !important;
  max-width: 340px !important;
}

.driver-popover-title {
  font-family: var(--font-sans, Inter, system-ui, sans-serif) !important;
  font-weight: 700 !important;
  font-size: 1rem !important;
  letter-spacing: -0.01em !important;
}

.driver-popover-description {
  font-family: var(--font-sans, Inter, system-ui, sans-serif) !important;
  font-size: 0.875rem !important;
  line-height: 1.5 !important;
}

.driver-popover-footer {
  gap: 8px !important;
}

.driver-popover-progress-text {
  font-family: var(--font-mono, JetBrains Mono, monospace) !important;
  font-size: 0.75rem !important;
}

.driver-popover-navigation-btns {
  gap: 8px !important;
}

.driver-popover-next-btn,
.driver-popover-prev-btn {
  font-family: var(--font-sans, Inter, system-ui, sans-serif) !important;
  font-weight: 600 !important;
  font-size: 0.8125rem !important;
  padding: 6px 14px !important;
  border-radius: var(--radius-sm, 8px) !important;
  border: 1px solid var(--dash-border, #1e2632) !important;
  background: var(--dash-surface, #111620) !important;
  color: var(--dash-text, #f1f5f9) !important;
  text-shadow: none !important;
}

.driver-popover-next-btn {
  background: var(--dash-accent, #ea580c) !important;
  border-color: var(--dash-accent, #ea580c) !important;
  color: #14100d !important;
}

.driver-popover-next-btn:hover,
.driver-popover-prev-btn:hover {
  background: var(--dash-elev, #18202c) !important;
}

.driver-popover-next-btn:hover {
  background: var(--dash-accent-hover, #f59e0b) !important;
}

.driver-popover-close-btn {
  color: var(--dash-text-3, #64748b) !important;
}

.driver-popover-close-btn:hover {
  color: var(--dash-text, #f1f5f9) !important;
}

.driver-highlighted-element {
  border-radius: var(--dash-radius, 8px) !important;
}

/* Skip element not found gracefully */
.driver-popover:has(.driver-popover-hidden) {
  display: none !important;
}
`;

export function ProductTour({ isRunning, steps, onComplete, onDismiss }: ProductTourProps) {
  const driverRef = useRef<ReturnType<typeof driver> | null>(null);
  const styleRef = useRef<HTMLStyleElement | null>(null);

  useEffect(() => {
    // Inject custom CSS once
    if (!styleRef.current) {
      styleRef.current = document.createElement('style');
      styleRef.current.textContent = TOUR_CUSTOM_CSS;
      document.head.appendChild(styleRef.current);
    }
    return () => {
      styleRef.current?.remove();
    };
  }, []);

  useEffect(() => {
    if (!isRunning) {
      driverRef.current?.destroy();
      driverRef.current = null;
      return;
    }

    // Convert our step format to driver.js format
    const driverSteps: DriveStep[] = steps
      .map((step) => ({
        element: step.element,
        popover: {
          title: step.popover.title,
          description: step.popover.description,
          side: step.popover.side,
        },
      }))
      .filter((step) => {
        // Skip steps where the element doesn't exist
        const el = document.querySelector(step.element);
        return el != null;
      });

    if (driverSteps.length === 0) {
      onDismiss();
      return;
    }

    const driverInstance = driver({
      showProgress: true,
      showButtons: ['next', 'previous', 'close'],
      nextBtnText: 'Next',
      prevBtnText: 'Back',
      doneBtnText: 'Finish',
      progressText: '{{current}} of {{total}}',
      animate: true,
      overlayColor: 'rgba(0, 0, 0, 0.75)',
      stagePadding: 8,
      stageRadius: 8,
      popoverClass: 'fc-tour-popover',
      steps: driverSteps,
      onDestroyStarted: () => {
        // Called when user clicks close or finishes
        driverInstance.destroy();
        driverRef.current = null;
        onDismiss();
      },
      onHighlightStarted: () => {
        // Ensure element is visible
      },
    });

    driverRef.current = driverInstance;
    driverInstance.drive();

    return () => {
      driverRef.current?.destroy();
      driverRef.current = null;
    };
  }, [isRunning, steps, onComplete, onDismiss]);

  // This component doesn't render anything visible
  return null;
}
