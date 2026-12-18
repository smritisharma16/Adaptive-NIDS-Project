import { useEffect, useRef, useState, useCallback, useContext, useMemo } from 'react';
import NIDSyCharacter from './NIDSyCharacter';
import './NIDSyCharacter.css';
import { NIDSyContext } from '../context/NIDSyContext';
import api, { alertsApi } from '../lib/api';

/**
 * NIDSy Chat Panel - Sliding panel for interacting with NIDSy
 * Features:
 * - Conversation history with timestamps
 * - User input with send button
 * - Typing indicator when NIDSy "thinks"
 * - Quick action prompts
 * - Minimize/close controls
 * - Auto-scroll to latest message
 * - Accessible keyboard navigation
 */
function NIDSyChatPanel() {
  const {
    state,
    closeChat,
    sendMessage,
    addNIDSyResponse,
  } = useContext(NIDSyContext);

  const characterState = state.characterState;

  const messagesEndRef = useRef(null);
  const inputRef = useRef(null);
  const [isMinimized, setIsMinimized] = useState(false);
  const [inputValue, setInputValue] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const [showQuickPrompts, setShowQuickPrompts] = useState(true);
  const [criticalAlertsData, setCriticalAlertsData] = useState([]);
  const [isLoadingCriticalAlerts, setIsLoadingCriticalAlerts] = useState(false);

  // Fetch critical alerts from API (all statuses, not just 'new') for chat awareness
  const fetchCriticalAlerts = useCallback(async () => {
    setIsLoadingCriticalAlerts(true);
    try {
      const response = await alertsApi.getAlerts({
        limit: 50,
        severity: 'critical' // No status filter - get ALL critical alerts
      });
      // API returns { success: true, data: { alerts: [...], ... } }
      const alerts = response.data?.data?.alerts || [];
      setCriticalAlertsData(alerts);
    } catch (error) {
      console.warn('NIDSy Chat: Failed to fetch critical alerts', error);
      setCriticalAlertsData([]);
    } finally {
      setIsLoadingCriticalAlerts(false);
    }
  }, []);

  // Fetch on mount and when chat opens
  useEffect(() => {
    fetchCriticalAlerts();
  }, [fetchCriticalAlerts]);

  // Also refetch periodically when chat is open
  useEffect(() => {
    if (!state.isChatOpen) return;
    const interval = setInterval(fetchCriticalAlerts, 30000); // Every 30 seconds
    return () => clearInterval(interval);
  }, [state.isChatOpen, fetchCriticalAlerts]);

  // Extract critical alerts with full event data from API-fetched data (includes all statuses)
  const criticalAlerts = useMemo(() => {
    return criticalAlertsData
      .map(a => ({
        alertId: a._id,
        eventId: a.event_id?.event_id,
        status: a.status,
        createdAt: a.createdAt,
        acknowledgedBy: a.acknowledged_by,
        acknowledgedAt: a.acknowledged_at,
        severity: a.event_id?.severity,
        detectionCategory: a.event_id?.detection_category,
        detectorStatus: a.event_id?.detector_status,
        sourceIp: a.event_id?.source_ip,
        destinationIp: a.event_id?.destination_ip,
        timestamp: a.event_id?.timestamp,
        detectionExplanation: a.event_id?.detection_explanation,
        maxZScore: a.event_id?.max_z_score,
        correlatedFeatures: a.event_id?.correlated_features,
      }));
  }, [criticalAlertsData]);

  // Quick action prompts based on current context
  const quickPrompts = [
    { label: 'Show critical alerts', action: 'Show me all critical alerts' },
    { label: 'Engine health status', action: 'What is the detection engine status?' },
    { label: 'Recent anomalies', action: 'Show recent anomalies' },
    { label: 'Investigation help', action: 'How do I investigate an alert?' },
    { label: 'Threat summary', action: 'Give me a threat summary' },
    { label: 'Configure rules', action: 'How do I configure detection rules?' },
  ];

  // Scroll to bottom when messages change
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [state.chatHistory]);

  // Focus input when panel opens
  useEffect(() => {
    if (state.isChatOpen && !isMinimized && inputRef.current) {
      inputRef.current.focus();
    }
  }, [state.isChatOpen, isMinimized]);

  const handleSend = useCallback(() => {
    const message = inputValue.trim();
    if (!message) return;

    setInputValue('');
    setShowQuickPrompts(false);
    sendMessage(message);
  }, [inputValue, sendMessage]);

  const handleQuickPrompt = useCallback((prompt) => {
    setInputValue(prompt);
    setShowQuickPrompts(false);
    handleSend();
  }, [handleSend]);

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const formatTime = (date) => {
    return new Date(date).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  // NIDSy's contextual responses (rule-based since no AI provider)
  const generateNIDSyResponse = useCallback((userMessage) => {
    const msg = userMessage.toLowerCase();

    // Critical alerts
    if (msg.includes('critical') || msg.includes('alert') || msg.includes('emergency')) {
      if (criticalAlerts.length > 0) {
        const latest = criticalAlerts[0];
        const details = [
          `🚨 **${criticalAlerts.length} critical alert${criticalAlerts.length !== 1 ? 's' : ''}** requiring immediate attention.`,
          '',
          `**Latest Critical Alert:**`,
          `- **Event ID:** ${latest.eventId || 'N/A'}`,
          `- **Alert ID:** ${latest.alertId || 'N/A'}`,
          `- **Status:** ${latest.status || 'new'}`,
          `- **Type:** ${latest.detectionCategory ? latest.detectionCategory.join(', ') : latest.detectorStatus || 'Unknown'}`,
          `- **Source:** ${latest.sourceIp || 'N/A'} → ${latest.destinationIp || 'N/A'}`,
          `- **Time:** ${latest.timestamp ? new Date(latest.timestamp).toLocaleString() : 'N/A'}`,
          `- **Explanation:** ${latest.detectionExplanation || 'No details available'}`,
          `- **Max Z-Score:** ${latest.maxZScore !== undefined ? latest.maxZScore.toFixed(1) : 'N/A'}`,
          `- **Correlated Features:** ${latest.correlatedFeatures?.join(', ') || 'None'}`,
          '',
          'I recommend checking the **Alerts** page for full details and initiating incident response procedures.',
        ].join('\n');
        return details;
      }
      return 'No critical alerts at this time. All systems are stable.';
    }

    // Engine health
    if (msg.includes('engine') || msg.includes('health') || msg.includes('status') || msg.includes('online')) {
      const health = state.engineHealth;
      if (!health) return 'Unable to retrieve engine health status.';
      return `Detection engine is **${health.status.toUpperCase()}**. ${health.lastCheck ? `Last checked: ${new Date(health.lastCheck).toLocaleString()}.` : ''} ${health.details ? `Details: ${health.details}` : ''}`;
    }

    // Anomalies
    if (msg.includes('anomal') || msg.includes('anomaly') || msg.includes('suspicious')) {
      return `Currently tracking **${state.activeWarningCount} warning-level** and **${state.activeCriticalCount} critical** anomalies. Would you like me to show the most recent ones or filter by severity?`;
    }

    // Investigation help
    if (msg.includes('investigat') || msg.includes('how to') || msg.includes('analyze') || msg.includes('forensic')) {
      return `**Investigation Workflow:**
1. Open the **Alerts** page and filter by severity
2. Click an alert to open the **Event Detail Drawer**
3. Review **packet captures**, **flow data**, and **MITRE ATT&CK tags**
4. Check **correlated events** in the timeline
5. Use **Threat Intelligence** lookup for IOCs
6. Document findings and update **incident status**

Need help with a specific alert?`;
    }

    // Threat summary
    if (msg.includes('threat') || msg.includes('summary') || msg.includes('overview') || msg.includes('posture')) {
      return `**Current Threat Posture:** ${state.activeCriticalCount > 0 ? '🔴 CRITICAL' : state.activeWarningCount > 0 ? '🟡 ELEVATED' : '🟢 NORMAL'}

- Critical Alerts: ${state.activeCriticalCount}
- Warning Alerts: ${state.activeWarningCount}
- Engine: ${state.engineHealth?.status?.toUpperCase() || 'UNKNOWN'}
- Last Updated: ${new Date().toLocaleTimeString()}

${state.activeCriticalCount > 0 ? '⚠️ Immediate action recommended on critical alerts.' : 'No immediate threats detected.'}`;
    }

    // Rules/config
    if (msg.includes('rule') || msg.includes('config') || msg.includes('signature') || msg.includes('threshold')) {
      return `**Detection Rule Management:**
- View/edit rules in **Configuration** → **Detection Rules**
- Adjust **anomaly thresholds** in **Configuration** → **Thresholds**
- **Sigma/Zeek/YARA** rules supported
- Test rules against **historical data** before enabling
- Monitor **rule performance** (hit rate, false positives)

Want me to navigate you to the Configuration page?`;
    }

    // Navigation
    if (msg.includes('go to') || msg.includes('navigate') || msg.includes('open') || msg.includes('show me')) {
      if (msg.includes('alert')) return 'Navigate to the **Alerts** page from the sidebar to view all alerts.';
      if (msg.includes('dashboard')) return 'The **Dashboard** shows real-time metrics and threat overview.';
      if (msg.includes('event') || msg.includes('detail')) return 'Click any alert row to open the **Event Detail Drawer**.';
      if (msg.includes('config') || msg.includes('setting')) return 'Access **Configuration** from the sidebar for rules, thresholds, and integrations.';
      if (msg.includes('analytic') || msg.includes('report')) return 'View **Analytics** for historical trends and reporting.';
      return 'Use the sidebar navigation to access: Dashboard, Alerts, Events, Analytics, Configuration, and Engine Control.';
    }

    // Greeting
    if (msg.match(/^(hi|hello|hey|help|what can you do)/)) {
      return `Hello! I'm **NIDSy**, your cybersecurity companion. I can help you with:

🔍 **Alert Investigation** - Analyze and triage security alerts
📊 **Threat Monitoring** - Real-time anomaly detection status
⚙️ **Configuration** - Detection rules, thresholds, integrations
📈 **Analytics** - Historical trends and reporting
🚨 **Incident Response** - Guided workflow for critical alerts

**Quick Actions:** Try the prompts below or ask me anything about your network security posture!`;
    }

    // Default response
    return `I understand you're asking about "${userMessage}". As your security companion, I can help with alert investigation, threat monitoring, configuration, and analytics. Try one of the quick prompts below, or visit the relevant page from the sidebar for detailed data.`;
  }, [criticalAlerts, state.activeWarningCount, state.engineHealth]);

  // Simulate NIDSy typing and responding
  useEffect(() => {
    if (state.chatHistory.length > 0) {
      const lastMsg = state.chatHistory[state.chatHistory.length - 1];
      if (lastMsg.sender === 'user' && !lastMsg.isNIDSyResponse) {
        setIsTyping(true);
        const typingDuration = 800 + Math.random() * 1200;

        setTimeout(() => {
          const response = generateNIDSyResponse(lastMsg.text);
          // Determine NIDSy state based on response content
          let nidsyState = 'happy';
          if (response.includes('🚨') || response.includes('CRITICAL') || response.includes('critical')) {
            nidsyState = 'warning';
          } else if (response.includes('engine') || response.includes('Engine')) {
            nidsyState = 'thinking';
          } else if (response.includes('investigat') || response.includes('forensic')) {
            nidsyState = 'investigating';
          }
          addNIDSyResponse(response, lastMsg.id, nidsyState);
          setIsTyping(false);
        }, typingDuration);
      }
    }
  }, [state.chatHistory, generateNIDSyResponse, addNIDSyResponse]);

  if (!state.isChatOpen) return null;

  return (
    <div className={`nidsy-chat-panel ${isMinimized ? 'minimized' : ''}`} role="dialog" aria-label="NIDSy Security Assistant" aria-modal="false">
      {/* Header */}
      <div className="nidsy-chat-header">
        <div className="nidsy-chat-avatar" onClick={() => setIsMinimized(!isMinimized)}>
          <NIDSyCharacter state={characterState} size="sm" />
          <span className={`nidsy-status-indicator ${state.engineHealth?.status === 'healthy' ? 'healthy' : state.engineHealth?.status === 'degraded' ? 'degraded' : 'offline'}`} aria-hidden="true" />
        </div>
        <div className="nidsy-chat-title">
          <h3>NIDSy Security Companion</h3>
          <span className="nidsy-chat-subtitle">
            {state.engineHealth?.status === 'healthy' ? '🟢 Systems Operational' :
             state.engineHealth?.status === 'degraded' ? '🟡 Degraded Performance' :
             '🔴 Engine Offline'}
          </span>
        </div>
        <div className="nidsy-chat-controls">
          <button
            className="nidsy-chat-btn"
            onClick={() => setIsMinimized(!isMinimized)}
            aria-label={isMinimized ? 'Expand chat' : 'Minimize chat'}
            tabIndex={0}
            type="button"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              {isMinimized ? (
                <polyline points="6 9 12 15 18 9" />
              ) : (
                <polyline points="18 15 12 9 6 15" />
              )}
            </svg>
          </button>
          <button
            className="nidsy-chat-btn"
            onClick={closeChat}
            aria-label="Close chat"
            tabIndex={0}
            type="button"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>
      </div>

      {/* Messages Area */}
      {!isMinimized && (
        <div className="nidsy-chat-messages" role="log" aria-live="polite" aria-label="Conversation history">
          {state.chatHistory.length === 0 ? (
            <div className="nidsy-welcome-message">
              <NIDSyCharacter state="happy" size="sm" />
              <div className="nidsy-welcome-text">
                <p><strong>Hello! I&apos;m NIDSy.</strong> Your adaptive cybersecurity companion.</p>
                <p>I monitor your network 24/7 and can help you investigate alerts, understand threats, and configure detection.</p>
                <div className="nidsy-quick-prompts" role="list" aria-label="Quick action prompts">
                  {quickPrompts.slice(0, 3).map((prompt, i) => (
                    <button
                      key={i}
                      className="nidsy-quick-prompt"
                      onClick={() => handleQuickPrompt(prompt.action)}
                      role="listitem"
                      tabIndex={0}
                      type="button"
                    >
                      {prompt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <>
              {state.chatHistory.map((msg) => (
                <div
                  key={msg.id}
                  className={`nidsy-message ${msg.sender === 'user' ? 'user' : 'nidsy'}`}
                  role="article"
                  aria-label={`${msg.sender === 'user' ? 'You' : 'NIDSy'} at ${formatTime(msg.timestamp)}`}
                >
                  <div className="nidsy-message-avatar">
                    {msg.sender === 'nidsy' && (
                      <NIDSyCharacter state={msg.nidsyState || characterState} size="xs" />
                    )}
                    {msg.sender === 'user' && (
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
                        <circle cx="12" cy="7" r="4" />
                      </svg>
                    )}
                  </div>
                  <div className="nidsy-message-content">
                    <div className="nidsy-message-bubble">
                      <p className="nidsy-message-text">{msg.text}</p>
                      <span className="nidsy-message-time">{formatTime(msg.timestamp)}</span>
                    </div>
                  </div>
                </div>
              ))}

              {/* Typing Indicator */}
              {isTyping && (
                <div className="nidsy-message nidsy typing-indicator" role="status" aria-live="polite" aria-label="NIDSy is typing">
                  <div className="nidsy-message-avatar">
                    <NIDSyCharacter state="thinking" size="xs" />
                  </div>
                  <div className="nidsy-message-content">
                    <div className="nidsy-typing-bubble">
                      <span className="nidsy-typing-dot" aria-hidden="true"></span>
                      <span className="nidsy-typing-dot" aria-hidden="true"></span>
                      <span className="nidsy-typing-dot" aria-hidden="true"></span>
                    </div>
                  </div>
                </div>
              )}

              <div ref={messagesEndRef} />
            </>
          )}
        </div>
      )}

      {/* Input Area */}
      {!isMinimized && (
        <div className="nidsy-chat-input-area">
          {showQuickPrompts && state.chatHistory.length > 0 && (
            <div className="nidsy-quick-prompts" role="list" aria-label="Quick action prompts">
              {quickPrompts.map((prompt, i) => (
                <button
                  key={i}
                  className="nidsy-quick-prompt"
                  onClick={() => handleQuickPrompt(prompt.action)}
                  role="listitem"
                  tabIndex={0}
                  type="button"
                >
                  {prompt.label}
                </button>
              ))}
            </div>
          )}

          <div className="nidsy-input-wrapper">
            <input
              ref={inputRef}
              type="text"
              className="nidsy-chat-input"
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask NIDSy about alerts, threats, configuration..."
              aria-label="Message NIDSy"
              disabled={isTyping}
            />
            <button
              className="nidsy-send-btn"
              onClick={handleSend}
              disabled={!inputValue.trim() || isTyping}
              aria-label="Send message"
              tabIndex={0}
              type="button"
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <line x1="22" y1="2" x2="11" y2="13" />
                <polygon points="22 2 15 22 11 13 22 2" />
              </svg>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default NIDSyChatPanel;