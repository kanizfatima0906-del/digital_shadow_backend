import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { dashboardSummary } from '../controllers/dashboardController.js';

const router = Router();
router.use(requireAuth);

router.get('/summary', dashboardSummary);

export default router;
