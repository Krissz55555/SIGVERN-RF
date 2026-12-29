#include "deep_evidence_codec.h"
extern "C" {
char sgr_incremental_state_bytes[sizeof(deep_evidence_codec::IncrementalEncoder)];
char sgr_workspace_bytes[sizeof(deep_evidence_codec::Workspace)];
char sgr_sha_bytes[sizeof(deep_evidence::Sha256)];
}
