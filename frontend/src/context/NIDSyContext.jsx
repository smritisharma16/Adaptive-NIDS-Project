import { createContext, useContext, useReducer, useEffect, useCallback, useRef } from 'react';
import api, { alertsApi } from '../lib/api';
import { useAuth } from './AuthContext';

/**
 * NIDSy Context - Global state management for the security companion
 * Handles:
 * - Chat panel state (open/closed/minimized, history)
 * - Character animation state
 * - Sound preferences (whistle alerts)
 * - Real-time alert monitoring from backend APIs
 * - Engine health polling
 * - Critical alert notifications
 */

const NIDSyContext = createContext(null);

// Initial state
const initialState = {
  // Authentication & connection
  isAuthenticated: false,
  user: null,

  // Chat panel
  isChatOpen: false,
  isChatMinimized: false,
  chatHistory: [],

  // Character
  characterState: 'idle',

  // Sound
  soundEnabled: true,

  // Alerts & monitoring
  activeCriticalCount: 0,
  activeWarningCount: 0,
  pendingCriticalAlert: false,
  lastAlertCheck: null,
  alerts: [],

  // Engine health
  engineHealth: null,
  isPolling: false,

  // Processing states
  isProcessing: false,
  isInvestigating: false,
  lastActionSuccess: false,

  // Test mode for local testing without database events
  isTestingMode: false,
};

// Action types
const ActionTypes = {
  // Auth
  SET_AUTH: 'SET_AUTH',
  LOGOUT: 'LOGOUT',

  // Chat
  OPEN_CHAT: 'OPEN_CHAT',
  CLOSE_CHAT: 'CLOSE_CHAT',
  TOGGLE_CHAT: 'TOGGLE_CHAT',
  MINIMIZE_CHAT: 'MINIMIZE_CHAT',
  ADD_MESSAGE: 'ADD_MESSAGE',
  CLEAR_HISTORY: 'CLEAR_HISTORY',
  MARK_NIDSY_RESPONSE: 'MARK_NIDSY_RESPONSE',

  // Character
  SET_CHARACTER_STATE: 'SET_CHARACTER_STATE',

  // Sound
  TOGGLE_SOUND: 'TOGGLE_SOUND',
  SET_SOUND_ENABLED: 'SET_SOUND_ENABLED',

  // Alerts
  SET_ALERTS: 'SET_ALERTS',
  UPDATE_ALERT_COUNTS: 'UPDATE_ALERT_COUNTS',
  SET_PENDING_CRITICAL: 'SET_PENDING_CRITICAL',
  DISMISS_CRITICAL: 'DISMISS_CRITICAL',

  // Engine
  SET_ENGINE_HEALTH: 'SET_ENGINE_HEALTH',
  SET_POLLING: 'SET_POLLING',

  // Processing
  SET_PROCESSING: 'SET_PROCESSING',
  SET_INVESTIGATING: 'SET_INVESTIGATING',
  SET_ACTION_SUCCESS: 'SET_ACTION_SUCCESS',

  // Test Mode (local testing)
  TRIGGER_TEST: 'TRIGGER_TEST',
  CLEAR_TEST: 'CLEAR_TEST',
};

/**
 * Get unique event ID from an alert object
 * Handles both MongoDB _id and string event_id field from populated SecurityEvent
 */
export function getEventId(alert) {
  // After population, event_id is the SecurityEvent document
  // SecurityEvent has both event_id (string UUID) and _id (ObjectId)
  if (alert.event_id?.event_id) return alert.event_id.event_id;  // String UUID
  if (alert.event_id?._id) return alert.event_id._id;           // ObjectId as fallback
  if (alert._id) return alert._id;                               // Direct ObjectId
  return null;
}

/**
 * Check if an alert is critical
 * Handles both populated event_id and direct severity access
 */
export function isCriticalAlert(alert) {
  // After population, event_id is the SecurityEvent document with severity field directly
  if (alert.event_id?.severity === 'critical') return true;
  // Fallback: check if severity is directly on alert (edge case)
  if (alert.severity === 'critical') return true;
  // Fallback: check if event_id is an ObjectId string (not fully populated)
  return false;
}

// Reducer
function nidsyReducer(state, action) {
  switch (action.type) {
    case ActionTypes.SET_AUTH:
      return {
        ...state,
        isAuthenticated: action.payload.isAuthenticated,
        user: action.payload.user,
        soundEnabled: action.payload.isAuthenticated
          ? (localStorage.getItem('nidsy_sound_enabled') !== 'false')
          : true,
      };

    case ActionTypes.LOGOUT:
      return {
        ...initialState,
        soundEnabled: localStorage.getItem('nidsy_sound_enabled') !== 'false',
      };

    case ActionTypes.OPEN_CHAT:
      return { ...state, isChatOpen: true, isChatMinimized: false };

    case ActionTypes.CLOSE_CHAT:
      return { ...state, isChatOpen: false, isChatMinimized: false };

    case ActionTypes.TOGGLE_CHAT:
      return { ...state, isChatOpen: !state.isChatOpen, isChatMinimized: false };

    case ActionTypes.MINIMIZE_CHAT:
      return { ...state, isChatMinimized: !state.isChatMinimized };

    case ActionTypes.ADD_MESSAGE: {
      const newMessage = {
        id: `msg_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
        sender: action.payload.sender,
        text: action.payload.text,
        timestamp: action.payload.timestamp || new Date().toISOString(),
        nidsyState: action.payload.nidsyState,
        isNIDSyResponse: false,
      };
      return {
        ...state,
        chatHistory: [...state.chatHistory, newMessage].slice(-100), // Keep last 100 messages
      };
    }

    case ActionTypes.CLEAR_HISTORY:
      return { ...state, chatHistory: [] };

    case ActionTypes.MARK_NIDSY_RESPONSE: {
      return {
        ...state,
        chatHistory: state.chatHistory.map(msg =>
          msg.id === action.payload.messageId
            ? { ...msg, isNIDSyResponse: true }
            : msg
        ),
      };
    }

    case ActionTypes.SET_CHARACTER_STATE: {
      const newCharState = action.payload;
      // Priority: higher = more urgent
      const priority = {
        testing: 10,
        critical: 9,
        offline: 8,
        warning: 7,
        investigating: 6,
        thinking: 5,
        success: 4,
        happy: 3,
        idle: 2,
      };
      const currentPriority = priority[state.characterState] || 0;
      const newPriority = priority[newCharState] || 0;

      // If a critical reaction is pending (recent new critical event), allow return to idle
      // as the temporary siren reaction expires after ~10 seconds.
      // Only block downgrade if there is a genuine offline/critical system condition
      // beyond the temporary alert reaction.
      const hasPendingCriticalReaction = state.pendingCriticalAlert;
      const hasOfflineCondition = state.engineHealth?.status === 'offline' || state.engineHealth?.status === 'degraded';

      // Block downgrade from critical only if there's a real offline condition
      // (not just unresolved alerts from previous events)
      if (hasOfflineCondition && !hasPendingCriticalReaction && newPriority < priority.offline) {
        return state; // Block downgrade from offline state
      }

      // If there's a pending critical reaction, allow return to idle
      // even if activeCriticalCount > 0 (alerts remain visible on dashboard)
      if (state.characterState === 'critical' && newPriority < priority.critical && hasPendingCriticalReaction) {
        // Allow downgrade to idle when the temporary reaction expires
      }

      return { ...state, characterState: newCharState };
    }

    case ActionTypes.TOGGLE_SOUND: {
      const newValue = !state.soundEnabled;
      localStorage.setItem('nidsy_sound_enabled', newValue.toString());
      return { ...state, soundEnabled: newValue };
    }

    case ActionTypes.SET_SOUND_ENABLED: {
      localStorage.setItem('nidsy_sound_enabled', action.payload.toString());
      return { ...state, soundEnabled: action.payload };
    }

    case ActionTypes.SET_ALERTS: {
      return { ...state, alerts: action.payload, lastAlertCheck: new Date().toISOString() };
    }

    case ActionTypes.UPDATE_ALERT_COUNTS: {
      // Count critical alerts from the currently fetched alerts (status: 'new').
      // The polling endpoint filters for status='new' only, so this count reflects
      // newly raised/unacknowledged critical alerts from the latest poll.
      // The count should never go to 0 just because a siren timed out —
      // existing alerts from earlier polls remain in the alerts array and are re-counted.
      const critical = action.payload.filter(a => isCriticalAlert(a)).length;
      // Check severity on populated event_id or directly on alert for warning/high/medium
      const warning = action.payload.filter(a => {
        const sev = a.event_id?.severity || a.severity;
        return sev === 'warning' || sev === 'high' || sev === 'medium';
      }).length;
      return {
        ...state,
        activeCriticalCount: critical,
        activeWarningCount: warning,
      };
    }

    case ActionTypes.SET_PENDING_CRITICAL:
      return { ...state, pendingCriticalAlert: action.payload };

    case ActionTypes.DISMISS_CRITICAL: {
      // Reset pendingCriticalAlert when dismissed
      // CharacterState returns to idle after the temporary reaction ends,
      // regardless of unresolved critical alerts still showing on dashboard.
      const newState = { ...state, pendingCriticalAlert: false };
      if (newState.characterState === 'critical') {
        newState.characterState = 'idle';
      }
      return newState;
    }

    case ActionTypes.SET_ENGINE_HEALTH:
      return { ...state, engineHealth: action.payload };

    case ActionTypes.SET_POLLING:
      return { ...state, isPolling: action.payload };

    case ActionTypes.SET_PROCESSING:
      return { ...state, isProcessing: action.payload };

    case ActionTypes.SET_INVESTIGATING:
      return { ...state, isInvestigating: action.payload };

    case ActionTypes.SET_ACTION_SUCCESS:
      return { ...state, lastActionSuccess: action.payload };

    case ActionTypes.TRIGGER_TEST: {
      return {
        ...state,
        pendingCriticalAlert: true,
        isTestingMode: true,
      };
    }

    case ActionTypes.CLEAR_TEST: {
      return {
        ...state,
        pendingCriticalAlert: false,
        isTestingMode: false,
      };
    }

    default:
      return state;
  }
}

export function NIDSyProvider({ children }) {
  const [state, dispatch] = useReducer(nidsyReducer, initialState);
  const { isAuthenticated, user } = useAuth();

  // Refs for cleanup
  const pollIntervalRef = useRef(null);
  const alertPollIntervalRef = useRef(null);
  const isMountedRef = useRef(true);
  const lastAlertCheckRef = useRef(new Date(0));

  // Use event-IDs Set for siren deduplication (fixes replay bug after refresh)
  const seenCriticalEventIdsRef = useRef(new Set());

  // Dedicated flag to track if we've completed the initial alert load
  // This must be independent of React state to avoid stale reads
  const hasInitialAlertLoadCompletedRef = useRef(false);

  // Reaction generation counter: each new critical event increments this.
  // The 10-second timeout only dismisses if its generation is still current,
  // preventing older timeouts from dismissing newer critical reactions.
  const criticalReactionGenerationRef = useRef(0);

  // Cleanup on unmount
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      if (pollIntervalRef.current) clearInterval(pollIntervalRef.current);
      if (alertPollIntervalRef.current) clearInterval(alertPollIntervalRef.current);
    };
  }, []);

  // Load sound preference from localStorage on init
  useEffect(() => {
    const saved = localStorage.getItem('nidsy_sound_enabled');
    if (saved !== null) {
      dispatch({ type: ActionTypes.SET_SOUND_ENABLED, payload: saved === 'true' });
    }
  }, []);

  // Sync auth state from AuthContext
  useEffect(() => {
    dispatch({ type: ActionTypes.SET_AUTH, payload: { isAuthenticated, user } });
  }, [isAuthenticated, user]);

  // Start polling when authenticated
  useEffect(() => {
    if (!isAuthenticated) {
      if (pollIntervalRef.current) clearInterval(pollIntervalRef.current);
      if (alertPollIntervalRef.current) clearInterval(alertPollIntervalRef.current);
      return;
    }

    // Poll engine health every 30 seconds
    const pollEngineHealth = async () => {
      try {
        dispatch({ type: ActionTypes.SET_POLLING, payload: true });
        const response = await api.getEngineHealth();
        if (isMountedRef.current) {
          dispatch({ type: ActionTypes.SET_ENGINE_HEALTH, payload: response.data });
        }
      } catch (error) {
        if (isMountedRef.current) {
          dispatch({
            type: ActionTypes.SET_ENGINE_HEALTH,
            payload: { status: 'offline', lastCheck: new Date().toISOString(), details: error.message }
          });
        }
      } finally {
        if (isMountedRef.current) {
          dispatch({ type: ActionTypes.SET_POLLING, payload: false });
        }
      }
    };

    // Poll alerts every 15 seconds
    const pollAlerts = async () => {
      try {
        // Filter for 'new' status (unresolved alerts - our definition of 'open')
        const response = await alertsApi.getAlerts({ limit: 50, status: 'new' });
        // API returns { success: true, data: { alerts: [...], pagination: {...}, stats: {...} } }
        const alerts = response.data?.data?.alerts || [];
        if (isMountedRef.current) {
          dispatch({ type: ActionTypes.SET_ALERTS, payload: alerts });

          // Update counts with new alerts
          dispatch({ type: ActionTypes.UPDATE_ALERT_COUNTS, payload: alerts });

          // Check for new critical alerts using event-ID deduplication
          const criticalAlerts = alerts.filter(isCriticalAlert);

          // FIRST POLL: Establish baseline of known critical events at startup
          // This baseline only contains alerts that existed before monitoring began.
          // After initial load, ANY new critical alert (not previously seen) will trigger.
          const isFirstPoll = !hasInitialAlertLoadCompletedRef.current;

          if (isFirstPoll) {
            // Establish baseline: record critical alerts seen at startup.
            // These are "existing" alerts from before monitoring started.
            for (const alert of criticalAlerts) {
              const eventId = getEventId(alert);
              if (eventId) {
                seenCriticalEventIdsRef.current.add(eventId);
              }
            }
            hasInitialAlertLoadCompletedRef.current = true;
          }

          // After initial baseline is set, detect ANY new critical alert not in baseline
          // This runs on every poll (unconditionally after baseline establishment)
          let hasNewCritical = false;
          const seenIds = new Set(seenCriticalEventIdsRef.current); // snapshot for this cycle

          if (!isFirstPoll) {
            for (const alert of criticalAlerts) {
              const eventId = getEventId(alert);
              // Only trigger if this event ID is NOT in our baseline
              if (eventId && !seenIds.has(eventId)) {
                hasNewCritical = true;
                // Add to baseline to prevent future replays of the same event
                seenCriticalEventIdsRef.current.add(eventId);
              }
            }
          }

          if (hasNewCritical) {
            // Reset lastAlertCheck to now to trigger siren
            lastAlertCheckRef.current = new Date();
            // Increment generation so older timeouts won't dismiss this newer reaction
            criticalReactionGenerationRef.current += 1;
            const currentGeneration = criticalReactionGenerationRef.current;
            dispatch({ type: ActionTypes.SET_PENDING_CRITICAL, payload: true });

            // Auto-dismiss after 10 seconds if not manually dismissed.
            // Only dismiss if this generation is still current (no newer event restarted the siren).
            setTimeout(() => {
              if (isMountedRef.current && criticalReactionGenerationRef.current === currentGeneration) {
                dispatch({ type: ActionTypes.DISMISS_CRITICAL });
              }
            }, 10000);
          }
        }
      } catch (error) {
        console.warn('NIDSy: Failed to poll alerts', error);
      }
    };

    // Initial polls
    pollEngineHealth();
    pollAlerts();

    // Set up intervals
    pollIntervalRef.current = setInterval(pollEngineHealth, 30000);
    alertPollIntervalRef.current = setInterval(pollAlerts, 15000);

    return () => {
      if (pollIntervalRef.current) clearInterval(pollIntervalRef.current);
      if (alertPollIntervalRef.current) clearInterval(alertPollIntervalRef.current);
    };
  }, [isAuthenticated]);

  // Action creators
  const actions = {
    openChat: useCallback(() => {
      dispatch({ type: ActionTypes.OPEN_CHAT });
    }, []),

    closeChat: useCallback(() => {
      dispatch({ type: ActionTypes.CLOSE_CHAT });
    }, []),

    toggleChat: useCallback(() => {
      dispatch({ type: ActionTypes.TOGGLE_CHAT });
    }, []),

    minimizeChat: useCallback(() => {
      dispatch({ type: ActionTypes.MINIMIZE_CHAT });
    }, []),

    sendMessage: useCallback((text) => {
      // Add user message
      dispatch({
        type: ActionTypes.ADD_MESSAGE,
        payload: { sender: 'user', text, timestamp: new Date().toISOString() }
      });

      // Set processing state
      dispatch({ type: ActionTypes.SET_PROCESSING, payload: true });
      dispatch({ type: ActionTypes.SET_CHARACTER_STATE, payload: 'thinking' });

      // The response will be generated by the chat panel component
      // which listens for the message and dispatches a custom event
    }, []),

    clearHistory: useCallback(() => {
      dispatch({ type: ActionTypes.CLEAR_HISTORY });
    }, []),

    addNIDSyResponse: useCallback((responseText, originalMessageId, nidsyState = 'happy') => {
      dispatch({
        type: ActionTypes.ADD_MESSAGE,
        payload: {
          sender: 'nidsy',
          text: responseText,
          timestamp: new Date().toISOString(),
          nidsyState,
        }
      });
      // Mark the original user message as having received a response
      dispatch({ type: ActionTypes.MARK_NIDSY_RESPONSE, payload: { messageId: originalMessageId } });

      // Reset processing state
      dispatch({ type: ActionTypes.SET_PROCESSING, payload: false });
      dispatch({ type: ActionTypes.SET_ACTION_SUCCESS, payload: true });
      dispatch({ type: ActionTypes.SET_CHARACTER_STATE, payload: nidsyState });

      // Reset to idle after a delay
      setTimeout(() => {
        dispatch({ type: ActionTypes.SET_ACTION_SUCCESS, payload: false });
      }, 3000);
    }, []),

    setCharacterState: useCallback((newState) => {
      dispatch({ type: ActionTypes.SET_CHARACTER_STATE, payload: newState });
    }, []),

    toggleSound: useCallback(() => {
      dispatch({ type: ActionTypes.TOGGLE_SOUND });
    }, []),

    setSoundEnabled: useCallback((enabled) => {
      dispatch({ type: ActionTypes.SET_SOUND_ENABLED, payload: enabled });
    }, []),

    dismissNotification: useCallback(() => {
      dispatch({ type: ActionTypes.DISMISS_CRITICAL });
    }, []),

    setInvestigating: useCallback((isInvestigating) => {
      dispatch({ type: ActionTypes.SET_INVESTIGATING, payload: isInvestigating });
      if (isInvestigating) {
        dispatch({ type: ActionTypes.SET_CHARACTER_STATE, payload: 'investigating' });
      }
    }, []),

    triggerTest: useCallback(() => {
      dispatch({ type: ActionTypes.TRIGGER_TEST });
    }, []),

    cancelTest: useCallback(() => {
      dispatch({ type: ActionTypes.CLEAR_TEST });
    }, []),

    // Manual refresh functions
    refreshEngineHealth: useCallback(async () => {
      try {
        const response = await api.getEngineHealth();
        dispatch({ type: ActionTypes.SET_ENGINE_HEALTH, payload: response.data });
      } catch (error) {
        dispatch({
          type: ActionTypes.SET_ENGINE_HEALTH,
          payload: { status: 'offline', lastCheck: new Date().toISOString(), details: error.message }
        });
      }
    }, []),

    refreshAlerts: useCallback(async () => {
      try {
        // Filter for 'new' status (unresolved alerts - our definition of 'open')
        const response = await alertsApi.getAlerts({ limit: 50, status: 'new' });
        // API returns { success: true, data: { alerts: [...], ... } }
        const alerts = response.data?.data?.alerts || [];
        dispatch({ type: ActionTypes.SET_ALERTS, payload: alerts });
        dispatch({ type: ActionTypes.UPDATE_ALERT_COUNTS, payload: alerts });
      } catch (error) {
        console.warn('NIDSy: Failed to refresh alerts', error);
      }
    }, []),
  };

  const value = {
    state,
    ...actions,
  };

  return (
    <NIDSyContext.Provider value={value}>
      {children}
    </NIDSyContext.Provider>
  );
}

// Custom hook for easy access
export function useNIDSy() {
  const context = useContext(NIDSyContext);
  if (!context) {
    throw new Error('useNIDSy must be used within a NIDSyProvider');
  }
  return context;
}

export { NIDSyContext };
export default NIDSyContext;