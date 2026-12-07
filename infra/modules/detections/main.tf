# One EventBridge rule per detections/<id>/ folder (D9). pattern.json is deployed as tested by CI;
# the fixture account id 111122223333 is replaced with the real account id.
locals {
  rule_ids = toset([for f in fileset(var.detections_dir, "*/rule.yml") : dirname(f)])
  rules = {
    for id in local.rule_ids : id => {
      meta    = yamldecode(file("${var.detections_dir}/${id}/rule.yml"))
      pattern = replace(file("${var.detections_dir}/${id}/pattern.json"), var.fixture_account_id, var.account_id)
    }
  }
}

resource "aws_cloudwatch_event_rule" "detection" {
  for_each      = local.rules
  name          = "${var.name}-${each.key}"
  description   = substr(each.value.meta.title, 0, 512)
  event_pattern = each.value.pattern
  # Read-only CloudTrail events (Get*/Describe*/List*) reach a rule only in this state (rule.yml readonly_events).
  state = try(each.value.meta.readonly_events, false) ? "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" : "ENABLED"
  tags  = merge(var.tags, { Rule = each.key, Severity = each.value.meta.severity })
}

resource "aws_cloudwatch_event_target" "alert" {
  for_each = local.rules
  rule     = aws_cloudwatch_event_rule.detection[each.key].name
  arn      = var.sns_topic_arn
}
