import { TimelineEvent } from '../models/index.js';

export async function createTimelineEvent({
  userId,
  eventType,
  title,
  description,
  severity = 'low',
  metadata = {},
  scanId = null,
  alertId = null,
  findingId = null,
  monitoredSourceId = null,
  transaction,
}) {
  return TimelineEvent.create({
    userId,
    eventType,
    title,
    description,
    severity,
    metadata,
    scanId,
    alertId,
    findingId,
    monitoredSourceId,
  }, { transaction });
}
