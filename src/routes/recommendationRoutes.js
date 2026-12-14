import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import { listRecommendations, updateRecommendation } from '../controllers/recommendationController.js';

const router = Router();
router.use(requireAuth);

router.get('/', listRecommendations);
router.patch('/:id', updateRecommendation);

export default router;
