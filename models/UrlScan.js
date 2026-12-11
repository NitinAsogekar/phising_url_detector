const mongoose = require('mongoose');

const indicatorSchema = new mongoose.Schema(
  {
    rule: { type: String, required: true },
    weight: { type: Number, default: 0 },
    detail: { type: String, default: '' }
  },
  { _id: false }
);

const urlScanSchema = new mongoose.Schema(
  {
    url: {
      type: String,
      required: true,
      trim: true
    },
    hostname: {
      type: String,
      required: true,
      trim: true,
      lowercase: true
    },
    riskScore: {
      type: Number,
      required: true,
      min: 0,
      max: 100
    },
    verdict: {
      type: String,
      enum: ['SAFE', 'SUSPICIOUS', 'PHISHING', 'INVALID'],
      required: true
    },
    indicators: [indicatorSchema],
    scannedBy: {
      type: String,
      default: 'Guest Analyst'
    }
  },
  { timestamps: true }
);

urlScanSchema.index({ createdAt: -1 });
urlScanSchema.index({ verdict: 1 });

module.exports = mongoose.model('UrlScan', urlScanSchema);