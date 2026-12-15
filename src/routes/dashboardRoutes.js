import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import {
  dashboardSummary,
  exportWorkspaceReport,
} from '../controllers/dashboardController.js';

const router = Router();
router.use(requireAuth);

router.get('/summary', dashboardSummary);
router.get('/export', exportWorkspaceReport);

export default router;
