package agentshield
import rego.v1
default permit := false
permit if {
  input.role == "agent"
  input.server == "aisx-local"
  input.tool == "inspect_status"
  input.resource == "status"
  "status:read" in input.scopes
  input.local_decision == "allow"
}
permit if {
  input.role == "agent"
  input.server == "aisx-local"
  input.tool == "retrieve_document"
  input.resource == "public-manual"
  "docs:read" in input.scopes
  input.local_decision == "allow"
}
permit if {
  input.role == "agent"
  input.server == "aisx-local"
  input.tool == "create_demo_ticket"
  input.resource == "demo-ticket"
  "ticket:write" in input.scopes
  input.local_decision == "review"
}
