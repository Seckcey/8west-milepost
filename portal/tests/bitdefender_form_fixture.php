<?php
declare(strict_types=1);

/**
 * One rendered form, as a browser sees it: the fields it would send when a script or a dialog submits it,
 * so without any button's own name and value, the text a person can read, and what they could type in.
 * A choice nobody made yet (a package, the old computer) is made here: the first one offered.
 *
 * @return array{fields:array<string,string>,typed:list<string>,text:string,buttons:list<string>}|null
 */
function bd_test_form(string $html, string $action): ?array
{
    $doc = new DOMDocument();
    $doc->loadHTML('<?xml encoding="UTF-8"><body>' . $html . '</body>', LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
    $xpath = new DOMXPath($doc);
    $form = $xpath->query('//form[.//input[@type="hidden" and @name="action" and @value="' . $action . '"]]')->item(0);
    if ($form === null) return null;
    $fields = $typed = $buttons = $chosen = [];
    foreach ($xpath->query('.//input | .//select | .//textarea | .//button', $form) as $control) {
        $name = $control->getAttribute('name');
        $type = strtolower($control->getAttribute('type'));
        if ($control->nodeName === 'button') { $buttons[] = trim($control->textContent); continue; }
        if ($control->nodeName === 'select') {
            $options = $xpath->query('.//option[@value!=""]', $control);
            $selected = $xpath->query('.//option[@selected and @value!=""]', $control)->item(0) ?? $options->item(0);
            if ($selected !== null) $fields[$name] = $selected->getAttribute('value');
        } elseif ($type === 'radio') {
            if ($control->hasAttribute('checked') || !isset($chosen[$name])) $fields[$name] = $control->getAttribute('value');
            $chosen[$name] = true;
        } elseif ($type === 'hidden') {
            $fields[$name] = $control->getAttribute('value');
        } else {
            $typed[] = $name;
            $fields[$name] = $control->getAttribute('value');
        }
    }
    return ['fields' => $fields, 'typed' => $typed, 'text' => $form->textContent, 'buttons' => $buttons];
}

/** The button is the whole confirmation: nothing to type, no phrase to read, and the form still sends what the server checks. */
function bd_test_button_confirms(string $html, string $action, string $button): bool
{
    $form = bd_test_form($html, $action);
    return $form !== null && $form['typed'] === [] && $form['buttons'] === [$button]
        && stripos(strip_tags($html), 'INSTALL BITDEFENDER') === false
        && ($form['fields']['confirm'] ?? null) === 'INSTALL BITDEFENDER';
}
