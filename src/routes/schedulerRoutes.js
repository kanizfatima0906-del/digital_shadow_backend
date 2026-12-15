import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import {
  getSchedulerStatus,
  triggerUserSchedulerRun,
} from '../controllers/schedulerController.js';

const router = Router();
router.use(requireAuth);

router.get('/status', getSchedulerStatus);
router.post('/run', triggerUserSchedulerRun);

export default router;
