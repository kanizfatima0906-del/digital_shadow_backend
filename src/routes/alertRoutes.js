import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { listAlerts, updateAlert } from '../controllers/alertController.js';

const router = Router();
router.use(requireAuth);

router.get('/', listAlerts);
router.patch('/:id', updateAlert);

export default router;
