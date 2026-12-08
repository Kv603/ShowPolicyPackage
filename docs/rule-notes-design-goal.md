# Design eight additional rule checks for Our Notes

Design eight additional checks for the **Our Notes** column in the Check Point Access Control Excel export. The exporter already checks for rule name/action conflicts, explicit UDP/53 allowances without TCP/53 on the same rule, and missing or generic rule names.

Evaluate every enabled rule, including inline-layer rules. A check may use evidence anywhere in the same package export, including related rules, layer order, and referenced objects. Across the eight checks, address security, operational reliability, and supportability. Attribute each observation to the rule a reviewer should inspect.

Deliver a design table with exactly eight distinct checks. For each, specify the flaw and its impact, the evidence required, the trigger and exceptions, and the exact proposed note with a concrete next step. Give one example that should trigger and one similar case that should pass. Explain how missing evidence affects the result. The deliverable is the design for review.
