//! Defense-in-depth presentation filtering. Visible text remains untrusted
//! and can contain prompt injection. Never derive authority from a snapshot.
use crate::{tools::ElementRef, url_guard::NormalizedOrigin, CoreError::InputAmbiguous, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_string_len: usize,
    pub max_output_bytes: usize,
}
impl Limits {
    /// Apply the authenticated snapshot budget without raising the default cap.
    pub fn from_grant(grant: &crate::grant::VerifiedGrant) -> Self {
        Self::default().with_snapshot_limit(grant.policy().max_snapshot_bytes)
    }

    pub fn with_snapshot_limit(mut self, max_snapshot_bytes: u64) -> Self {
        self.max_output_bytes = self
            .max_output_bytes
            .min(usize::try_from(max_snapshot_bytes).unwrap_or(usize::MAX));
        self
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1048576,
            max_nodes: 4096,
            max_depth: 32,
            max_string_len: 4096,
            max_output_bytes: 65536,
        }
    }
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct InputNode {
    tag: String,
    text: String,
    hidden: bool,
    aria_hidden: bool,
    origin: Option<String>,
    ref_id: Option<ElementRef>,
    children: Vec<InputNode>,
}
#[derive(Serialize, Debug)]
pub struct Node {
    pub tag: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<ElementRef>,
    pub children: Vec<Node>,
}
#[derive(Serialize, Debug)]
pub struct Snapshot {
    pub untrusted_page_data: bool,
    pub origin: NormalizedOrigin,
    pub doc_epoch: u64,
    pub incomplete: bool,
    pub stripped_hidden_node_count: usize,
    pub nodes: Vec<Node>,
}

struct Filter<'a> {
    limits: Limits,
    allowed: &'a [NormalizedOrigin],
    remaining: usize,
    hidden: usize,
    epoch: u64,
    bytes: usize,
}
impl Filter<'_> {
    fn charge(&mut self, n: usize) -> Option<()> {
        self.bytes = self.bytes.checked_sub(n)?;
        Some(())
    }
    fn walk(&mut self, list: Vec<InputNode>, depth: usize, visible: bool) -> Option<Vec<Node>> {
        let mut out = Vec::new();
        for n in list {
            self.remaining = self.remaining.checked_sub(1)?;
            if depth > self.limits.max_depth
                || [&n.tag, &n.text]
                    .into_iter()
                    .chain(n.origin.iter())
                    .chain(n.ref_id.iter().flat_map(|r| [&r.session_id, &r.frame_id]))
                    .any(|s| s.len() > self.limits.max_string_len)
            {
                return None;
            }
            let tag = n.tag.trim().to_ascii_lowercase();
            let strip = n.hidden
                || n.aria_hidden
                || matches!(
                    tag.as_str(),
                    "noscript" | "template" | "script" | "style" | "comment" | "#comment"
                );
            if strip {
                self.hidden += 1
            }
            let frame = tag == "iframe";
            let origin = n
                .origin
                .as_deref()
                .and_then(|s| NormalizedOrigin::parse(s).ok());
            let opaque = matches!(
                tag.as_str(),
                "frame" | "object" | "embed" | "portal" | "fencedframe"
            ) || frame && !origin.as_ref().is_some_and(|o| self.allowed.contains(o));
            let show = visible && !strip;
            let mut node = Node {
                tag,
                text: n.text,
                ref_id: n.ref_id,
                children: Vec::new(),
            };
            if opaque {
                node.text = format!(
                    "iframe({})",
                    origin.as_ref().map_or("opaque", NormalizedOrigin::as_str)
                );
                node.ref_id = None;
            }
            if show {
                if node.text.len() > self.limits.max_string_len
                    || node
                        .ref_id
                        .as_ref()
                        .is_some_and(|r| r.doc_epoch != self.epoch)
                {
                    return None;
                }
                // Account for the shallow object and separator before retaining children.
                self.charge(node.tag.len() + node.text.len())?;
                let size = serde_json::to_vec(&node).ok()?.len();
                self.charge(
                    size - node.tag.len() - node.text.len() + usize::from(!out.is_empty()),
                )?;
            }
            node.children = self.walk(n.children, depth + 1, show && !opaque)?;
            if show {
                out.push(node)
            }
        }
        Some(out)
    }
}
/// Input is a JSON array of AX nodes. The adapter maps visibility flags to
/// booleans. If even the empty envelope cannot fit, return an error.
pub fn sanitize(
    input: &[u8],
    origin: NormalizedOrigin,
    doc_epoch: u64,
    allowed: &[NormalizedOrigin],
    limits: Limits,
) -> Result<Snapshot> {
    let cap = limits.max_output_bytes.min(65536);
    let mut snapshot = Snapshot {
        untrusted_page_data: true,
        origin,
        doc_epoch,
        incomplete: true,
        stripped_hidden_node_count: 0,
        nodes: Vec::new(),
    };
    let base = serde_json::to_vec(&snapshot)?.len();
    if base > cap {
        return Err(InputAmbiguous);
    }
    if input.len() > limits.max_input_bytes
        || snapshot.origin.as_str().len() > limits.max_string_len
    {
        return Ok(snapshot);
    }
    let Ok(nodes) = serde_json::from_slice(input) else {
        return Ok(snapshot);
    };
    let mut filter = Filter {
        limits,
        allowed,
        remaining: limits.max_nodes,
        hidden: 0,
        epoch: doc_epoch,
        bytes: cap - base,
    };
    let filtered = filter.walk(nodes, 1, true);
    snapshot.stripped_hidden_node_count = filter.hidden;
    if serde_json::to_vec(&snapshot)?.len() > cap {
        snapshot.stripped_hidden_node_count = 0;
        return Ok(snapshot);
    }
    if let Some(nodes) = filtered {
        if filter.bytes > filter.hidden.to_string().len() - 1 {
            snapshot.incomplete = false;
            snapshot.nodes = nodes
        }
    }
    Ok(snapshot)
}
