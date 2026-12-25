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
  background: var(--dash-elev) !important;
  color: var(--dash-text) !important;
  border: 1px solid var(--dash-border) !important;
  border-radius: var(--dash-radius) !important;
  box-shadow: var(--shadow-modal) !important;
  max-width: 340px !important;
}

.driver-popover-arrow-side-left.driver-popover-arrow {
  border-left-color: var(--dash-elev) !important;
}
.driver-popover-arrow-side-right.driver-popover-arrow {
  border-right-color: var(--dash-elev) !important;
}
.driver-popover-arrow-side-top.driver-popover-arrow {
  border-top-color: var(--dash-elev) !important;
}
.driver-popover-arrow-side-bottom.driver-popover-arrow {
  border-bottom-color: var(--dash-elev) !important;
}

.driver-popover-title {
  font-family: var(--font-sans) !important;
  font-weight: 600 !important;
  font-size: 0.95rem !important;
  letter-spacing: -0.01em !important;
  color: var(--dash-text) !important;
}

.driver-popover-description {
  font-family: var(--font-sans) !important;
  font-size: 0.8125rem !important;
  line-height: 1.55 !important;
  color: var(--dash-text-2) !important;
}

.driver-popover-footer {
  gap: 8px !important;
}

.driver-popover-progress-text {
  font-family: var(--font-mono) !important;
  font-size: 0.75rem !important;
  color: var(--dash-text-3) !important;
}

.driver-popover-navigation-btns {
  gap: 8px !important;
}

.driver-popover-next-btn,
.driver-popover-prev-btn {
  font-family: var(--font-sans) !important;
  font-weight: 600 !important;
  font-size: 0.8125rem !important;
  padding: 6px 14px !important;
  border-radius: var(--radius-sm) !important;
  border: 1px solid var(--dash-border) !important;
  background: var(--dash-surface) !important;
  color: var(--dash-text) !important;
  text-shadow: none !important;
}

.driver-popover-next-btn {
  background: var(--dash-accent) !important;
  border-color: var(--dash-accent) !important;
  color: var(--dash-bg) !important;
}

.driver-popover-next-btn:hover,
.driver-popover-prev-btn:hover {
  background: var(--dash-elev) !important;
}

.driver-popover-next-btn:hover {
  background: var(--dash-accent-hover) !important;
}

.driver-popover-close-btn {
  color: var(--dash-text-3) !important;
}

.driver-popover-close-btn:hover {
  color: var(--dash-text) !important;
}

.driver-highlighted-element {
  border-radius: var(--dash-radius) !important;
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
        // Called on Finish, Esc, close button, or overlay click. Both
        // completion and dismissal persist so the tour never nags.
        const activeIndex =
          typeof driverInstance.getActiveIndex === 'function'
            ? driverInstance.getActiveIndex()
            : undefined;
        const finished =
          typeof activeIndex === 'number' && activeIndex >= driverSteps.length - 1;
        driverInstance.destroy();
        driverRef.current = null;
        if (finished) onComplete();
        else onDismiss();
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
