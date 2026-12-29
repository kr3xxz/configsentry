# Prefixes without a full token behind them.
resource "aws_ssm_parameter" "notes" {
  name  = "/cs-fixture/token-notes"
  type  = "String"
  value = "tokens look like ghp_... or xoxb-...; AIza is the Google prefix; npm_ and github_pat_ exist too"
}
