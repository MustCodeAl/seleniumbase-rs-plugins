//! The Kahn resolver: orders plugins by phase, `requires`, `after` and `before`.

use std::collections::{BTreeSet, HashMap};

use crate::error::{PluginError, Result};
use crate::metadata::Phase;

/// What the resolver needs to know about one plugin.
#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub name: String,
    pub phase: Phase,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
}

/// The indexes of `nodes` in run order. Among ready nodes the lowest
/// `(phase, insertion index)` goes first, so a set of legacy plugins keeps its
/// insertion order.
pub(crate) fn resolve(nodes: &[Node]) -> Result<Vec<usize>> {
    let index: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| (node.name.as_str(), idx))
        .collect();
    // edges[first] holds every dependent index that must run after `first`.
    let mut edges: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); nodes.len()];
    for (idx, node) in nodes.iter().enumerate() {
        for required in &node.requires {
            let Some(&dep) = index.get(required.as_str()) else {
                return Err(PluginError::MissingDependency {
                    plugin: node.name.clone(),
                    missing: required.clone(),
                });
            };
            edges[dep].insert(idx);
        }
        for other in &node.conflicts {
            if index.contains_key(other.as_str()) {
                return Err(PluginError::Conflict {
                    a: node.name.clone(),
                    b: other.clone(),
                });
            }
        }
        for name in &node.after {
            if let Some(&dep) = index.get(name.as_str()) {
                edges[dep].insert(idx);
            }
        }
        for name in &node.before {
            if let Some(&later) = index.get(name.as_str()) {
                edges[idx].insert(later);
            }
        }
    }
    let mut indegree = vec![0usize; nodes.len()];
    for targets in &edges {
        for &target in targets {
            indegree[target] += 1;
        }
    }
    let mut ready: BTreeSet<(Phase, usize)> = (0..nodes.len())
        .filter(|&idx| indegree[idx] == 0)
        .map(|idx| (nodes[idx].phase, idx))
        .collect();
    let mut order = Vec::with_capacity(nodes.len());
    while let Some(&(phase, idx)) = ready.iter().next() {
        ready.remove(&(phase, idx));
        order.push(idx);
        for &target in &edges[idx] {
            indegree[target] -= 1;
            if indegree[target] == 0 {
                ready.insert((nodes[target].phase, target));
            }
        }
    }
    if order.len() < nodes.len() {
        let stuck = (0..nodes.len())
            .filter(|idx| !order.contains(idx))
            .map(|idx| nodes[idx].name.clone())
            .collect();
        return Err(PluginError::Cycle(stuck));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, phase: Phase) -> Node {
        Node {
            name: name.to_owned(),
            phase,
            requires: Vec::new(),
            conflicts: Vec::new(),
            after: Vec::new(),
            before: Vec::new(),
        }
    }

    fn names(nodes: &[Node]) -> Vec<String> {
        resolve(nodes)
            .expect("resolve dependency order")
            .into_iter()
            .map(|i| nodes[i].name.clone())
            .collect()
    }

    #[test]
    fn phase_then_insertion_order() {
        let nodes = [
            node("watch", Phase::Observe),
            node("a", Phase::Normal),
            node("env", Phase::Prepare),
            node("b", Phase::Normal),
        ];
        assert_eq!(names(&nodes), ["env", "a", "b", "watch"]);
    }

    #[test]
    fn edges_override_phase_and_missing_after_is_ignored() {
        let mut late = node("late", Phase::Prepare);
        late.after.push("a".to_owned());
        late.after.push("absent".to_owned());
        let mut node_b = node("b", Phase::Normal);
        node_b.before.push("a".to_owned());
        let nodes = [late, node("a", Phase::Normal), node_b];
        assert_eq!(names(&nodes), ["b", "a", "late"]);
    }

    #[test]
    fn requires_cycle_conflict_and_missing_are_errors() {
        let mut node_a = node("a", Phase::Normal);
        node_a.requires.push("b".to_owned());
        let mut node_b = node("b", Phase::Normal);
        node_b.requires.push("a".to_owned());
        assert!(matches!(
            resolve(&[node_a.clone(), node_b]),
            Err(PluginError::Cycle(_))
        ));
        assert!(matches!(
            resolve(&[node_a]),
            Err(PluginError::MissingDependency { .. })
        ));
        let mut node_c = node("c", Phase::Normal);
        node_c.conflicts.push("d".to_owned());
        assert!(matches!(
            resolve(&[node_c, node("d", Phase::Normal)]),
            Err(PluginError::Conflict { .. })
        ));
    }
}
