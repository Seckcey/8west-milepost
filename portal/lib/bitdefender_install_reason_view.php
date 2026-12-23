<?php
declare(strict_types=1);

function bd_customer_install_render_reason(array $context, int $clientId): void
{
    $reason = $context['eligibility']['reason'];
    // The question stands right above this line then, and says the rest.
    $asked = $reason === 'match_needs_answer' && ($context['match_question'] ?? []) !== [];
    echo e($asked ? 'No installation can start until you answer the question above.' : bd_deploy_reason_text($reason));
    if ($clientId <= 0 || !($context['may_review_client'] ?? false)) return;
    if ($reason === 'customer_company_not_linked') {
        echo ' <a href="' . e(mp_bd_workspace_url('computers', $clientId) . '#client-connection') . '">Review client connection</a>';
    } elseif ($reason === 'no_package_available') {
        echo ' <a href="' . e(mp_bd_workspace_url('products', $clientId)) . '">Review client packages</a>';
    }
}
