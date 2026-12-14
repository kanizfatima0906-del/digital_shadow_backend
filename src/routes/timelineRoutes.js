import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { listTimeline } from '../controllers/timelineController.js';

const router = Router();
router.use(requireAuth);
router.get('/', listTimeline);

export default router;
