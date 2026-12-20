<?php
declare(strict_types=1);

// Explain an installation outcome or refusal in plain language.
function bd_deploy_outcome_text(string $code): string
{
    throw new RuntimeException('not implemented: bd_deploy_outcome_text');
}

// List progress step keys and their display labels in order.
function bd_progress_steps(): array
{
    throw new RuntimeException('not implemented: bd_progress_steps');
}

// Project the deployment, its history and computer availability into safe display fields.
function bd_progress_view(?array $deployment, array $events, array $agentRow, int $now): array
{
    throw new RuntimeException('not implemented: bd_progress_view');
}
