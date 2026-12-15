import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { urlCheckRateLimit } from '../middleware/urlCheckRateLimit.js';
import {
  checkUrlSafety,
  listUrlSafetyChecks,
} from '../controllers/urlSafetyController.js';

const router = Router();
router.use(requireAuth);
router.post('/check', urlCheckRateLimit, checkUrlSafety);
router.get('/history', listUrlSafetyChecks);

export default router;
