const mongoose = require('mongoose');

const incidentReportSchema = new mongoose.Schema(
  {
    ticketId: {
      type: String,
      required: true,
      unique: true
    },
    title: {
      type: String,
      required: true,
      trim: true
    },
    suspiciousUrl: {
      type: String,
      required: true,
      trim: true
    },
    senderEmail: {
      type: String,
      trim: true,
      default: 'Unknown'
    },
    severity: {
      type: String,
      enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
      default: 'MEDIUM'
    },
    status: {
      type: String,
      enum: ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'],
      default: 'OPEN'
    },
    description: {
      type: String,
      default: ''
    },
    socNotes: {
      type: String,
      default: ''
    },
    reportedBy: {
      type: String,
      default: 'External Reporter'
    },
    assignedTo: {
      type: String,
      default: 'Unassigned'
    }
  },
  { timestamps: true }
);

incidentReportSchema.index({ status: 1, createdAt: -1 });

module.exports = mongoose.model('IncidentReport', incidentReportSchema);