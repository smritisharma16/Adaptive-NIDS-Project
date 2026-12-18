import React, { useEffect, useRef, useState, useCallback, useContext } from 'react';
import NIDSyCharacter from './NIDSyCharacter';
import './NIDSyCharacter.css';
import { NIDSyContext } from '../context/NIDSyContext';

/**
 * NIDSy Floating Companion - Bottom-right animated cybersecurity officer
 * Features:
 * - Character with dynamic state based on alerts/engine health
 * - Speech bubble with contextual messages
 * - Notification badge for critical alerts
 * - Sound toggle for whistle alerts
 * - Click to open chat panel
 * - Reduced motion & audio policy compliance
 * - Local test button for testing animation/sound without database events
 */

// Speech messages per state (module-level constant)
const speechMessages = {
  idle: [
    "Monitoring network traffic...",
    "All systems nominal.",
    "Analyzing packet flows...",
    "Standing watch.",
  ],
  happy: [
    "Threat neutralized successfully!",
    "Great job securing the network!",
    "Anomaly resolved. Well done!",
    "System health optimal.",
  ],
  thinking: [
    "Correlating event patterns...",
    "Analyzing behavioral anomalies...",
    "Processing threat intelligence...",
    "Evaluating risk factors...",
  ],
  warning: [
    "Suspicious activity detected!",
    "Elevated threat level. Investigating...",
    "Anomaly threshold exceeded.",
    "Review recommended for flagged events.",
  ],
  critical: [
    "🚨 CRITICAL ALERT! Immediate action required!",
    "🚨 Active intrusion detected!",
    "🚨 Multiple critical anomalies!",
    "🚨 THREAT LEVEL: MAXIMUM",
  ],
  investigating: [
    "Deep scanning suspicious traffic...",
    "Forensic analysis in progress...",
    "Tracing attack vectors...",
    "Gathering threat evidence...",
  ],
  success: [
    "Incident resolved successfully!",
    "Threat contained and mitigated.",
    "Security posture restored.",
    "Excellent response time!",
  ],
  offline: [
    "Detection engine offline!",
    "Cannot reach monitoring service.",
    "Engine health check failed.",
    "Attempting reconnection...",
  ],
  testing: [
    "🚨 CRITICAL ALERT! TESTING NIDSY RESPONSE!",
  ],
};

function NIDSyFloatingCompanion() {
  const {
    state,
    openChat,
    toggleSound,
    dismissNotification,
    setCharacterState,
    triggerTest,
    cancelTest,
  } = useContext(NIDSyContext);

  const characterState = state.characterState;
  const pendingCriticalAlert = state.pendingCriticalAlert;
  const soundEnabled = state.soundEnabled;
  const isTestingMode = state.isTestingMode;

  // Compute whether to show urgent speech based on state
  const shouldShowUrgentSpeech = characterState === 'critical' || characterState === 'offline' || isTestingMode;

  const [isHovered, setIsHovered] = useState(false);
  const [speechMessage, setSpeechMessage] = useState('');
  const [showSpeech, setShowSpeech] = useState(false);
  const speechTimeoutRef = useRef(null);
  const messageCycleRef = useRef(null);
  const audioCtxRef = useRef(null);
  const testTimeoutRef = useRef(null);
  // Track if whistle has been played for current pendingCriticalAlert to prevent replays
  const whistlePlayedRef = useRef(false);

  // Cleanup tests timeout reference on unmount
  const clearTestTimeout = useCallback(() => {
    if (testTimeoutRef.current) {
      clearTimeout(testTimeoutRef.current);
      testTimeoutRef.current = null;
    }
  }, []);

  // Cleanup test timeout on unmount
  useEffect(() => {
    return () => {
      clearTestTimeout();
    };
  }, [clearTestTimeout]);

  // Determine character state based on system status
  const computeCharacterState = useCallback(() => {
    if (isTestingMode) return 'testing';
    if (pendingCriticalAlert) return 'critical';
    if (state.engineHealth?.status === 'offline' || state.engineHealth?.status === 'degraded') return 'offline';
    if (state.activeWarningCount > 0) return 'warning';
    if (state.isInvestigating) return 'investigating';
    if (state.lastActionSuccess) return 'success';
    if (state.isProcessing) return 'thinking';
    return 'idle';
  }, [state, pendingCriticalAlert, isTestingMode]);

  // Update character state when system state changes
  useEffect(() => {
    const newState = computeCharacterState();
    setCharacterState(newState);
  }, [computeCharacterState, setCharacterState]);

  // Handle speech bubble messages
  useEffect(() => {
    const currentState = characterState;
    const messages = speechMessages[currentState] || speechMessages.idle;

    // Immediate message for critical/offline/testing states
    if (shouldShowUrgentSpeech) {
      setSpeechMessage(messages[0]);
      setShowSpeech(true);
      return;
    }

    let msgIndex = 0;

    const showNextMessage = () => {
      if (!isHovered) {
        setSpeechMessage(messages[msgIndex]);
        setShowSpeech(true);
        msgIndex = (msgIndex + 1) % messages.length;

        speechTimeoutRef.current = setTimeout(() => {
          setShowSpeech(false);
          messageCycleRef.current = setTimeout(showNextMessage, 8000 + Math.random() * 4000);
        }, 4000);
      }
    };

    showNextMessage();

    return () => {
      if (speechTimeoutRef.current) clearTimeout(speechTimeoutRef.current);
      if (messageCycleRef.current) clearTimeout(messageCycleRef.current);
    };
  }, [characterState, isHovered, shouldShowUrgentSpeech]);

  // Play whistle sound for critical alerts (but not for test mode - handled in test function)
  const playWhistleSound = useCallback(() => {
    try {
      if (!state.soundEnabled) return false;
      // Reuse AudioContext if available and not closed
      if (!audioCtxRef.current || audioCtxRef.current.state === 'closed') {
        audioCtxRef.current = new (window.AudioContext || window.webkitAudioContext)();
      }

      const audioCtx = audioCtxRef.current;
      if (audioCtx.state === 'suspended') audioCtx.resume();

      const oscillator = audioCtx.createOscillator();
      const gainNode = audioCtx.createGain();

      oscillator.type = 'sine';
      oscillator.frequency.setValueAtTime(1200, audioCtx.currentTime);
      oscillator.frequency.exponentialRampToValueAtTime(2400, audioCtx.currentTime + 0.15);
      oscillator.frequency.exponentialRampToValueAtTime(800, audioCtx.currentTime + 0.35);
      oscillator.frequency.exponentialRampToValueAtTime(1800, audioCtx.currentTime + 0.5);
      oscillator.frequency.exponentialRampToValueAtTime(600, audioCtx.currentTime + 0.7);

      gainNode.gain.setValueAtTime(0.3, audioCtx.currentTime);
      gainNode.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 0.8);

      oscillator.connect(gainNode);
      gainNode.connect(audioCtx.destination);

      oscillator.start(audioCtx.currentTime);
      oscillator.stop(audioCtx.currentTime + 0.8);
      return true;
    } catch (e) {
      console.warn('NIDSy: Could not play whistle sound', e);
      return false;
    }
  }, [state.soundEnabled]);

  // Effect for playing whistle on new critical alerts
  // The Context handles event-ID deduplication and only sets pendingCriticalAlert for NEW alerts
  useEffect(() => {
    // Reset guard whenever pendingCriticalAlert becomes false, regardless of soundEnabled
    if (!pendingCriticalAlert) {
      whistlePlayedRef.current = false;
      return;
    }

    // Only play sound when soundEnabled is true and whistle hasn't been played
    if (state.soundEnabled && !whistlePlayedRef.current) {
      whistlePlayedRef.current = true;
      playWhistleSound();
    }
  }, [pendingCriticalAlert, state.soundEnabled, playWhistleSound]);

  // Handle critical alert dismissal (also cancels test mode if active)
  const handleDismissCritical = () => {
    if (isTestingMode) {
      handleCancelTest();
      return;
    }
    dismissNotification();
    setShowSpeech(false);
    whistlePlayedRef.current = false;
  };

  // Play scream sound effect for critical alerts
  const playScreamSound = useCallback(() => {
    try {
      if (!audioCtxRef.current || audioCtxRef.current.state === 'closed') {
        audioCtxRef.current = new (window.AudioContext || window.webkitAudioContext)();
      }

      const audioCtx = audioCtxRef.current;
      if (audioCtx.state === 'suspended') audioCtx.resume();

      // Create scream effect - starting at high pitch, ramping down rapidly
      const oscillator = audioCtx.createOscillator();
      const gainNode = audioCtx.createGain();
      const filter = audioCtx.createBiquadFilter();

      filter.type = 'highpass';
      filter.frequency.setValueAtTime(800, audioCtx.currentTime);

      oscillator.type = 'square';
      oscillator.frequency.setValueAtTime(1200, audioCtx.currentTime);
      oscillator.frequency.exponentialRampToValueAtTime(400, audioCtx.currentTime + 0.3);
      oscillator.frequency.exponentialRampToValueAtTime(200, audioCtx.currentTime + 0.5);

      gainNode.gain.setValueAtTime(0.4, audioCtx.currentTime);
      gainNode.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 1.0);

      oscillator.connect(filter);
      filter.connect(gainNode);
      gainNode.connect(audioCtx.destination);

      oscillator.start(audioCtx.currentTime);
      oscillator.stop(audioCtx.currentTime + 1.0);
    } catch (e) {
      console.warn('NIDSy: Could not play scream sound', e);
    }
  }, []);

  // Play whistle sound for testing mode
  const playWhistleForTest = useCallback(() => {
    try {
      if (!audioCtxRef.current || audioCtxRef.current.state === 'closed') {
        audioCtxRef.current = new (window.AudioContext || window.webkitAudioContext)();
      }
      const audioCtx = audioCtxRef.current;
      if (audioCtx.state === 'suspended') audioCtx.resume();

      const oscillator = audioCtx.createOscillator();
      const gainNode = audioCtx.createGain();

      oscillator.type = 'sine';
      oscillator.frequency.setValueAtTime(1200, audioCtx.currentTime);
      oscillator.frequency.exponentialRampToValueAtTime(2400, audioCtx.currentTime + 0.15);
      oscillator.frequency.exponentialRampToValueAtTime(800, audioCtx.currentTime + 0.35);
      oscillator.frequency.exponentialRampToValueAtTime(1800, audioCtx.currentTime + 0.5);
      oscillator.frequency.exponentialRampToValueAtTime(600, audioCtx.currentTime + 0.7);

      gainNode.gain.setValueAtTime(0.3, audioCtx.currentTime);
      gainNode.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 0.8);

      oscillator.connect(gainNode);
      gainNode.connect(audioCtx.destination);

      oscillator.start(audioCtx.currentTime);
      oscillator.stop(audioCtx.currentTime + 0.8);
    } catch (e) {
      console.warn('NIDSy: Could not play whistle sound', e);
    }
  }, []);

  // Local test function - triggers NIDSy critical animation and sound
  const handleLocalTest = useCallback(() => {
    // Use context action to trigger test mode
    triggerTest();

    // Show urgent speech message
    setSpeechMessage("🚨 CRITICAL ALERT! TESTING NIDSY RESPONSE!");
    setShowSpeech(true);

    // Play both whistle and scream sounds if enabled
    if (soundEnabled) {
      playWhistleForTest();
      setTimeout(playScreamSound, 300);
    }

    // Auto-reset after 8 seconds
    testTimeoutRef.current = setTimeout(() => {
      cancelTest();
      setCharacterState('idle');
      setShowSpeech(false);
    }, 8000);
  }, [triggerTest, cancelTest, soundEnabled, playScreamSound, playWhistleForTest, setCharacterState]);

  // Cancel test mode (manual dismiss)
  const handleCancelTest = useCallback(() => {
    clearTestTimeout();
    cancelTest();
    setShowSpeech(false);
    setSpeechMessage('');
  }, [cancelTest, clearTestTimeout]);

  // Cleanup test timeout on unmount
  useEffect(() => {
    return () => {
      clearTestTimeout();
    };
  }, [clearTestTimeout]);

  if (!state.isAuthenticated) return null;

  return (
    <div
      className="nidsy-floating-companion"
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      role="region"
      aria-label="NIDSy Security Companion"
    >
      {/* Speech Bubble */}
      {showSpeech && speechMessage && (
        <div
          className={`nidsy-speech-bubble ${characterState === 'critical' || characterState === 'offline' ? 'nidsy-speech-urgent' : ''}`}
          role="status"
          aria-live={characterState === 'critical' ? 'assertive' : 'polite'}
          aria-atomic="true"
        >
          <p className="nidsy-speech-text">{speechMessage}</p>
          <span className="nidsy-speech-tail" aria-hidden="true" />
        </div>
      )}

      {/* Character Container */}
      <div
        className="nidsy-character-wrapper"
        onClick={openChat}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openChat(); }}}
        role="button"
        aria-label={`NIDSy Security Companion - ${characterState}. Click to open chat.`}
        tabIndex={0}
      >
        <NIDSyCharacter state={characterState} size="md" />

        {/* Notification Badge for Critical Alerts */}
        {(state.activeCriticalCount > 0 || pendingCriticalAlert) && (
          <span
            className="nidsy-notification-badge"
            aria-label={`${state.activeCriticalCount} critical alert${state.activeCriticalCount !== 1 ? 's' : ''}`}
            role="status"
            aria-live="polite"
          >
            {state.activeCriticalCount > 9 ? '9+' : state.activeCriticalCount}
          </span>
        )}

        {/* Sound Toggle Indicator */}
        <button
          className={`nidsy-sound-toggle ${state.soundEnabled ? 'enabled' : 'muted'}`}
          onClick={(e) => { e.stopPropagation(); toggleSound(); }}
          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); toggleSound(); }}}
          aria-label={state.soundEnabled ? 'Disable alert sounds' : 'Enable alert sounds'}
          aria-pressed={state.soundEnabled}
          tabIndex={0}
          type="button"
        >
          <svg
            className="nidsy-sound-icon"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            {state.soundEnabled ? (
              <>
                <polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5" />
                <path d="M19.07 4.93a10 10 0 0 1 0 14.14M15.54 8.46a5 5 0 0 1 0 7.07" />
              </>
            ) : (
              <>
                <polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5" />
                <line x1="23" y1="9" x2="17" y2="15" />
                <line x1="17" y1="9" x2="23" y2="15" />
              </>
            )}
          </svg>
        </button>

        {/* Dismiss Critical Alert Button */}
        {(pendingCriticalAlert || state.activeCriticalCount > 0) && (
          <button
            className="nidsy-dismiss-critical"
            onClick={(e) => { e.stopPropagation(); handleDismissCritical(); }}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); handleDismissCritical(); }}}
            aria-label="Dismiss critical alert notification"
            tabIndex={0}
            type="button"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        )}

        {/* Test Button - for testing animation/sound without database events */}
        <button
          className={`nidsy-test-button ${isTestingMode ? 'testing' : ''}`}
          onClick={(e) => {
            e.stopPropagation();
            if (isTestingMode) {
              handleCancelTest();
            } else {
              handleLocalTest();
            }
          }}
          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); isTestingMode ? handleCancelTest() : handleLocalTest(); }}}
          aria-label={isTestingMode ? 'Cancel test mode' : 'Test NIDSy animation and sound'}
          aria-pressed={isTestingMode}
          tabIndex={0}
          type="button"
          title="Test NIDSy response"
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="10" />
            <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
            <line x1="12" y1="17" x2="12.01" y2="17" />
          </svg>
        </button>
      </div>

      {/* Chat Open Hint */}
      {isHovered && !state.isChatOpen && (
        <div className="nidsy-chat-hint" aria-hidden="true">
          <span>Click to chat</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
        </div>
      )}
    </div>
  );
}

export default NIDSyFloatingCompanion;