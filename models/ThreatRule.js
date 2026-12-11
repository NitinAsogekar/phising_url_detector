const mongoose = require('mongoose');

const threatRuleSchema = new mongoose.Schema(
  {
    type: {
      type: String,
      enum: ['domain', 'keyword', 'tld'],
      required: true
    },
    value: {
      type: String,
      required: true,
      trim: true,
      lowercase: true
    },
    severity: {
      type: String,
      enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
      default: 'HIGH'
    },
    notes: {
      type: String,
      trim: true,
      default: ''
    },
    active: {
      type: Boolean,
      default: true
    },
    createdBy: {
      type: String,
      default: 'SOC Analyst'
    }
  },
  { timestamps: true }
);

threatRuleSchema.index({ active: 1, type: 1 });

module.exports = mongoose.model('ThreatRule', threatRuleSchema);