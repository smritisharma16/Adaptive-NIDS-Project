import React from 'react'
import { classNames } from '../lib/utils'

const nidsySvg = (
  <svg viewBox="0 0 120 120" className="nidsy-svg" aria-hidden="true">
    <defs>
      <filter id="nidsy-shadow" x="-20%" y="-20%" width="140%" height="140%">
        <feDropShadow dx="0" dy="2" stdDeviation="3" floodColor="#0F172A" floodOpacity="0.15" />
      </filter>
    </defs>
    <g className="nidsy-prop-alarm nidsy-layer">
      <circle cx="60" cy="56" r="50" fill="none" stroke="#F43F5E" strokeWidth="2" strokeDasharray="5 4" opacity="0.65" />
    </g>
    <g className="nidsy-body-group" filter="url(#nidsy-shadow)">
      {/* Boots & Legs */}
      <rect x="47" y="92" width="10" height="16" rx="3" fill="#1E293B" />
      <rect x="63" y="92" width="10" height="16" rx="3" fill="#1E293B" />
      <rect x="45" y="104" width="13" height="6" rx="3" fill="#0F172A" />
      <rect x="62" y="104" width="13" height="6" rx="3" fill="#0F172A" />
      {/* Left Arm */}
      <g className="nidsy-arm-left">
        <rect x="33" y="70" width="9" height="20" rx="4.5" fill="#1E293B" />
        <rect x="33" y="84" width="9" height="3" fill="#14B8A6" />
        <circle cx="37.5" cy="91" r="4" fill="#FDE2CE" />
        <g className="nidsy-prop-magnifier nidsy-layer">
          <line x1="34" y1="88" x2="22" y2="74" stroke="#475569" strokeWidth="3" strokeLinecap="round" />
          <circle cx="18" cy="68" r="8" fill="#E0F2FE" stroke="#0F766E" strokeWidth="2.5" />
        </g>
      </g>
      {/* Right Arm */}
      <g className="nidsy-arm-right">
        <rect x="78" y="70" width="9" height="20" rx="4.5" fill="#1E293B" />
        <rect x="78" y="84" width="9" height="3" fill="#14B8A6" />
        <circle cx="82.5" cy="91" r="4" fill="#FDE2CE" />
        <g className="nidsy-prop-thumbsup nidsy-layer">
          <rect x="81" y="83" width="3.5" height="6" rx="1.5" fill="#FDE2CE" />
        </g>
      </g>
      {/* Torso / Navy Uniform */}
      <rect x="42" y="67" width="36" height="28" rx="8" fill="#1E293B" />
      <polygon points="52,67 60,75 68,67" fill="#14B8A6" />
      <rect x="42" y="85" width="36" height="4" fill="#0F172A" />
      <rect x="56" y="84" width="8" height="6" rx="1" fill="#F59E0B" />
      {/* Small Security Badge */}
      <path d="M66 74 L72 74 L72 79 C72 81.5 69 83 69 83 C69 83 66 81.5 66 79 Z" fill="#14B8A6" stroke="#CCFBF1" strokeWidth="0.8" />
      {/* Head Group */}
      <g className="nidsy-head-group">
        {/* Hair Back */}
        <circle cx="60" cy="48" r="24" fill="#3F2E26" />
        {/* Face */}
        <ellipse cx="60" cy="49" rx="20" ry="18" fill="#FDE2CE" />
        {/* Blush */}
        <ellipse cx="47" cy="53" rx="3.2" ry="1.8" fill="#FDA4AF" opacity="0.7" />
        <ellipse cx="73" cy="53" rx="3.2" ry="1.8" fill="#FDA4AF" opacity="0.7" />
        {/* Hair Bangs */}
        <path d="M40 44 Q48 34 60 39 Q72 34 80 44 Q74 31 60 31 Q46 31 40 44 Z" fill="#3F2E26" />
        {/* Eyes */}
        <g className="nidsy-eyes-blink">
          <g className="nidsy-eyes-normal nidsy-layer">
            <circle cx="51" cy="49" r="4.2" fill="#0F172A" />
            <circle cx="69" cy="49" r="4.2" fill="#0F172A" />
            <circle cx="52.4" cy="47.5" r="1.4" fill="#FFFFFF" />
            <circle cx="70.4" cy="47.5" r="1.4" fill="#FFFFFF" />
          </g>
          <g className="nidsy-eyes-up nidsy-layer">
            <circle cx="51" cy="48" r="4.2" fill="#0F172A" />
            <circle cx="69" cy="48" r="4.2" fill="#0F172A" />
            <circle cx="51.5" cy="46.2" r="1.5" fill="#FFFFFF" />
            <circle cx="69.5" cy="46.2" r="1.5" fill="#FFFFFF" />
          </g>
          <g className="nidsy-eyes-happy nidsy-layer">
            <path d="M47 50 Q51 45 55 50" fill="none" stroke="#0F172A" strokeWidth="2.4" strokeLinecap="round" />
            <path d="M65 50 Q69 45 73 50" fill="none" stroke="#0F172A" strokeWidth="2.4" strokeLinecap="round" />
          </g>
          <g className="nidsy-eyes-wide nidsy-layer">
            <circle cx="51" cy="49" r="5.2" fill="#FFFFFF" stroke="#0F172A" strokeWidth="1.6" />
            <circle cx="69" cy="49" r="5.2" fill="#FFFFFF" stroke="#0F172A" strokeWidth="1.6" />
            <circle cx="51" cy="49" r="2.2" fill="#0F172A" />
            <circle cx="69" cy="49" r="2.2" fill="#0F172A" />
          </g>
          <g className="nidsy-eyes-serious nidsy-layer">
            <circle cx="51" cy="49.5" r="3.8" fill="#0F172A" />
            <circle cx="69" cy="49.5" r="3.8" fill="#0F172A" />
            <circle cx="52" cy="48.2" r="1.2" fill="#FFFFFF" />
            <circle cx="70" cy="48.2" r="1.2" fill="#FFFFFF" />
          </g>
        </g>
        {/* Eyebrows */}
        <g className="nidsy-brows-normal nidsy-layer">
          <path d="M47 42 Q51 40 55 42" fill="none" stroke="#3F2E26" strokeWidth="1.6" strokeLinecap="round" />
          <path d="M65 42 Q69 40 73 42" fill="none" stroke="#3F2E26" strokeWidth="1.6" strokeLinecap="round" />
        </g>
        <g className="nidsy-brows-worried nidsy-layer">
          <path d="M46 43 Q51 41 55 39" fill="none" stroke="#3F2E26" strokeWidth="1.8" strokeLinecap="round" />
          <path d="M65 39 Q69 41 74 43" fill="none" stroke="#3F2E26" strokeWidth="1.8" strokeLinecap="round" />
        </g>
        <g className="nidsy-brows-serious nidsy-layer">
          <path d="M46 40 L55 43" fill="none" stroke="#3F2E26" strokeWidth="1.8" strokeLinecap="round" />
          <path d="M74 40 L65 43" fill="none" stroke="#3F2E26" strokeWidth="1.8" strokeLinecap="round" />
        </g>
        {/* Mouths */}
        <path className="nidsy-mouth-smile nidsy-layer" d="M56 57 Q60 61 64 57" fill="none" stroke="#0F172A" strokeWidth="1.8" strokeLinecap="round" />
        <path className="nidsy-mouth-big-smile nidsy-layer" d="M55 56 Q60 64 65 56 Z" fill="#E11D48" stroke="#0F172A" strokeWidth="1.4" />
        <circle className="nidsy-mouth-think nidsy-layer" cx="61" cy="58" r="1.8" fill="#0F172A" />
        <path className="nidsy-mouth-worried nidsy-layer" d="M56 59 Q60 56 64 59" fill="none" stroke="#0F172A" strokeWidth="1.8" strokeLinecap="round" />
        <ellipse className="nidsy-mouth-scream nidsy-layer" cx="60" cy="58.5" rx="4.2" ry="5" fill="#E11D48" stroke="#0F172A" strokeWidth="1.5" />
        <line className="nidsy-mouth-serious nidsy-layer" x1="56" y1="58" x2="64" y2="58" stroke="#0F172A" strokeWidth="1.8" strokeLinecap="round" />
        {/* Officer Cap */}
        <path d="M34 33 Q60 15 86 33 L82 40 L38 40 Z" fill="#1E293B" />
        <rect x="38" y="34" width="44" height="4" rx="1.5" fill="#14B8A6" />
        <path d="M37 38 Q60 44 83 38" fill="#0F172A" />
        <path d="M56 23 L64 23 L64 28 C64 31 60 32.5 60 32.5 C60 32.5 56 31 56 28 Z" fill="#14B8A6" />
      </g>
    </g>
  </svg>
)

export function NIDSyCharacter({
  state = 'idle',
  size = 'md',
  className = '',
  reducedMotion = false
}) {
  const sizeClasses = {
    sm: 'w-16 h-16',
    md: 'w-24 h-24',
    lg: 'w-32 h-32',
    xl: 'w-40 h-40',
    '2xl': 'w-48 h-48',
  }

  const containerClasses = classNames(
    'nidsy-character-container',
    'inline-flex items-center justify-center',
    sizeClasses[size] || sizeClasses.md,
    className,
    reducedMotion && 'nidsy-reduced-motion'
  )

  return (
    <div className={containerClasses} data-nidsy-state={state}>
      {nidsySvg}
    </div>
  )
}

export default NIDSyCharacter;

export const NIDSY_STATES = [
  { id: 'idle', label: 'Idle', description: 'Blinking, breathing, looking around, occasional wave' },
  { id: 'happy', label: 'Happy', description: 'Smiling, bouncing, celebrating with both hands' },
  { id: 'thinking', label: 'Thinking', description: 'Looking upward, hand on chin, blinking' },
  { id: 'warning', label: 'Warning', description: 'Worried expression, pointing toward anomaly' },
  { id: 'critical', label: 'Critical', description: 'Wide eyes, screaming mouth, dramatic jump, urgent pointing' },
  { id: 'investigating', label: 'Investigating', description: 'Serious expression, magnifying glass gesture' },
  { id: 'success', label: 'Success', description: 'Smiling, thumbs-up, celebration' },
  { id: 'offline', label: 'Offline', description: 'Concerned expression when engine disconnected' },
  { id: 'testing', label: 'Testing', description: 'Critical alert simulation for testing NIDSy response' },
]

export const STATE_SPEECH = {
  idle: [
    "All clear! I'm keeping an eye on your network.",
    "Monitoring traffic... everything looks normal.",
    "Baselines stable. No anomalies detected.",
    "C++ engine humming along nicely.",
  ],
  happy: [
    "Monitoring is running smoothly! All baselines look great!",
    "Excellent! The adaptive thresholds are perfectly tuned.",
    "Great job! Your network is healthy and secure.",
  ],
  thinking: [
    "Let me check the C++14 rolling statistical baselines...",
    "Analyzing the current telemetry data...",
    "Computing adaptive thresholds against recent observations...",
  ],
  warning: [
    "Something looks unusual! Let's inspect the traffic.",
    "Warning anomaly detected. Port diversity exceeded threshold.",
    "Elevated packet rate observed. Investigating...",
  ],
  critical: [
    "OFFICER ALERT! WE HAVE A NETWORK ANOMALY!",
    "CRITICAL ANOMALY DETECTED! Immediate investigation required!",
    "RED ALERT! Packet rate exceeded critical threshold!",
  ],
  investigating: [
    "Follow me! Let's inspect the Detection Engine.",
    "Magnifying glass ready. Examining the feature windows...",
    "Deep diving into the event logs for details...",
  ],
  success: [
    "Great work! This alert has been resolved.",
    "Threat neutralized! Network returning to baseline.",
    "Excellent! The anomaly has been contained.",
  ],
  offline: [
    "Engine connection interrupted! C++ sensor is offline.",
    "Detection engine degraded. Attempting to reconnect...",
    "Unable to reach the statistical core. Check engine health.",
  ],
  testing: [
    "🚨 CRITICAL ALERT! TESTING NIDSY RESPONSE!",
  ],
}

export function getRandomSpeech(state) {
  const speeches = STATE_SPEECH[state] || STATE_SPEECH.idle
  return speeches[Math.floor(Math.random() * speeches.length)]
}

export function getStateBadgeClass(state) {
  const badgeClasses = {
    idle: 'bg-success-50 text-success-700 border-success-200',
    happy: 'bg-primary-50 text-primary-700 border-primary-200',
    thinking: 'bg-secondary-50 text-secondary-700 border-secondary-200',
    warning: 'bg-warning-50 text-warning-700 border-warning-200',
    critical: 'bg-danger-600 text-white border-danger-700',
    investigating: 'bg-secondary-50 text-secondary-700 border-secondary-200',
    success: 'bg-primary-50 text-primary-700 border-primary-200',
    offline: 'bg-warning-50 text-warning-700 border-warning-200',
    testing: 'bg-danger-600 text-white border-danger-700',
  }
  return badgeClasses[state] || badgeClasses.idle
}

export function getStateBadgeLabel(state) {
  const labels = {
    idle: 'NORMAL',
    happy: 'HAPPY',
    thinking: 'THINKING',
    warning: 'WARNING',
    critical: 'CRITICAL',
    investigating: 'INVESTIGATE',
    success: 'RESOLVED',
    offline: 'OFFLINE',
    testing: 'TESTING',
  }
  return labels[state] || 'UNKNOWN'
}