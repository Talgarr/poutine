package scanner

import (
	"github.com/boostsecurityio/poutine/models"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestWorkflowDiagnosticPreservesParserMessage(t *testing.T) {
	var pkg models.PackageInsights
	require.NoError(t, NewGithubActionWorkflowParser().ParseFromMemory([]byte("on: [\n"), ".github/workflows/broken.yml", &pkg))
	require.Len(t, pkg.WorkflowParseErrors, 1)
	require.Contains(t, pkg.WorkflowParseErrors[0].Message, "line")
	require.Positive(t, pkg.WorkflowParseErrors[0].Line)
	require.Equal(t, "yaml_decode_error", pkg.WorkflowParseErrors[0].Reason)
	require.Empty(t, pkg.GithubActionsWorkflows)
}

func TestLocalActionDiagnosticPreservesParserMessage(t *testing.T) {
	var pkg models.PackageInsights
	require.NoError(t, NewGithubActionsMetadataParser().ParseFromMemory([]byte("runs: [\n"), "local/action.yml", &pkg))
	require.Len(t, pkg.WorkflowParseErrors, 1)
	require.Contains(t, pkg.WorkflowParseErrors[0].Message, "line")
	require.Positive(t, pkg.WorkflowParseErrors[0].Line)
	require.Empty(t, pkg.GithubActionsMetadata)
}

func TestLocalActionMissingRuntimeIsAParserDiagnostic(t *testing.T) {
	var pkg models.PackageInsights
	require.NoError(t, NewGithubActionsMetadataParser().ParseFromMemory([]byte("name: Unresolved\ninputs: {}\n"), "local/action.yml", &pkg))
	require.Empty(t, pkg.GithubActionsMetadata)
	require.Len(t, pkg.WorkflowParseErrors, 1)
	require.Equal(t, "local/action.yml", pkg.WorkflowParseErrors[0].Path)
	require.Contains(t, pkg.WorkflowParseErrors[0].Message, "runtime")
}
