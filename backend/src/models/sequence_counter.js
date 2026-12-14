/**
 * Sequence counter for atomic processing_sequence generation
 * Ensures unique, continuous sequence numbers across application restarts
 */

const mongoose = require('mongoose');

const SequenceCounterSchema = new mongoose.Schema({
  _id: { type: String, required: true, default: 'event_sequence' },
  current_value: { type: Number, required: true, default: 0 },
  last_updated: { type: Date, default: Date.now }
});

// Create and register the model
const SequenceCounter = mongoose.model('SequenceCounter', SequenceCounterSchema);

/**
 * Atomically increment the sequence counter
 * @returns {Promise<number>} The new sequence number
 */
const incrementSequence = async () => {
  try {
    const counter = await SequenceCounter.findOneAndUpdate(
      { _id: 'event_sequence' },
      { $inc: { current_value: 1 }, last_updated: new Date() },
      { new: true, upsert: true }
    );
    return counter.current_value;
  } catch (error) {
    console.error('[Sequence] Failed to increment sequence counter:', error.message);
    throw new Error('Failed to generate sequence number');
  }
};

/**
 * Get the current sequence value without incrementing
 * Used to initialize the counter on restart based on existing records
 * @returns {Promise<number>} The current sequence value
 */
const getCurrentSequence = async () => {
  try {
    const counter = await SequenceCounter.findOne({ _id: 'event_sequence' });
    if (counter) {
      return counter.current_value;
    }
    // Counter doesn't exist yet, return 0
    return 0;
  } catch (error) {
    console.error('[Sequence] Failed to get current sequence:', error.message);
    throw error;
  }
};

/**
 * Initialize the sequence counter from existing records
 * This ensures continuity across application restarts using numeric ordering
 * @returns {Promise<number>} The initialized sequence value
 */
const initializeSequenceFromDB = async () => {
  try {
    // Compute true numeric maximum processing_sequence from existing events
    const SecurityEvent = mongoose.models.SecurityEvent;
    let maxValue = 0;

    if (SecurityEvent) {
      const maxResult = await SecurityEvent.aggregate([
        {
          $match: {
            processing_sequence: { $exists: true, $regex: /^\d+$/ }
          }
        },
        {
          $addFields: {
            seq_num: {
              $convert: { input: '$processing_sequence', to: 'long', onError: 0, onNull: 0 }
            }
          }
        },
        { $sort: { seq_num: -1 } },
        { $limit: 1 },
        { $project: { seq_num: 1 } }
      ]);

      if (maxResult.length > 0) {
        const parsedMax = Number(maxResult[0].seq_num);
        if (Number.isFinite(parsedMax) && parsedMax >= 0) {
          maxValue = parsedMax;
        }
      }
    }

    // Ensure counter exists and is at least maxValue (never lower than persisted events)
    const counter = await SequenceCounter.findOneAndUpdate(
      { _id: 'event_sequence' },
      {
        $max: { current_value: maxValue },
        $set: { last_updated: new Date() }
      },
      { new: true, upsert: true }
    );

    console.log(`[Sequence] Initialized counter at: ${counter.current_value} (max DB event sequence: ${maxValue})`);
    return counter.current_value;
  } catch (error) {
    console.error('[Sequence] Failed to initialize sequence counter:', error.message);
    throw error;
  }
};

module.exports = {
  SequenceCounterSchema,
  SequenceCounter,
  incrementSequence,
  getCurrentSequence,
  initializeSequenceFromDB
};