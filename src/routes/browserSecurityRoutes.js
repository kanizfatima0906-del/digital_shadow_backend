import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import {
  checkBrowserSecurity,
  listBrowserSecurityChecks,
} from '../controllers/browserSecurityController.js';

const router = Router();
router.use(requireAuth);

router.post('/check', checkBrowserSecurity);
router.get('/history', listBrowserSecurityChecks);

export default router;
