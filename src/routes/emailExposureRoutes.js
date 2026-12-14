import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { emailCheckRateLimit } from '../middleware/emailCheckRateLimit.js';
import {
  checkEmailExposureForUser,
  listEmailExposureChecks,
} from '../controllers/emailExposureController.js';

const router = Router();
router.use(requireAuth);

router.post('/check', emailCheckRateLimit, checkEmailExposureForUser);
router.get('/history', listEmailExposureChecks);

export default router;
