# Workflow analysis

Vocabulary for declared workflow configuration.

## Language

**Declared working directory**:
The working-directory value explicitly specified at a workflow, job, or step scope, without inheriting a value from another scope. An explicitly empty value is distinct from an absent declaration.

**Declared cache mode**:
The cache-mode value explicitly specified at a workflow or job scope, without inheritance or event-dependent defaults. A declaration alone does not establish effective cache access or a configured cache operation.
