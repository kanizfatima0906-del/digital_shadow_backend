import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import {
  createMonitoredSource,
  deleteMonitoredSource,
  listMonitoredSources,
  recheckMonitoredSource,
  updateMonitoredSource,
} from '../controllers/monitoredSourceController.js';

const router = Router();
router.use(requireAuth);

router.post('/', createMonitoredSource);
router.get('/', listMonitoredSources);
router.patch('/:id', updateMonitoredSource);
router.delete('/:id', deleteMonitoredSource);
router.post('/:id/recheck', recheckMonitoredSource);

export default router;
