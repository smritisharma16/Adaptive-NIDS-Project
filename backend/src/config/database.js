/**
 * MongoDB connection utility with bounded retry logic
 * Essential for reliable cloud deployments where MongoDB Atlas may have brief unavailability
 */

const mongoose = require('mongoose');

const MAX_RETRIES = 3;
const RETRY_DELAY_MS = 2000;

const connectDB = async () => {
  const mongoUri = process.env.MONGODB_URI || 'mongodb://localhost:27017/nid_alert_system';
  const options = {
    // Connection options for reliability
    serverSelectionTimeoutMS: 5000,
    socketTimeoutMS: 45000,
    maxPoolSize: 10,
    retryWrites: true
  };

  let attempts = 0;

  while (attempts < MAX_RETRIES) {
    try {
      await mongoose.connect(mongoUri, options);
      console.log(`MongoDB connected successfully (attempt ${attempts + 1})`);
      return true;
    } catch (error) {
      attempts++;
      console.error(`MongoDB connection attempt ${attempts} failed: ${error.message}`);
      
      if (attempts < MAX_RETRIES) {
        console.log(`Retrying in ${RETRY_DELAY_MS}ms...`);
        await new Promise(resolve => setTimeout(resolve, RETRY_DELAY_MS));
      } else {
        console.error('MongoDB connection failed after maximum retries');
        throw error;
      }
    }
  }
};

module.exports = connectDB;
