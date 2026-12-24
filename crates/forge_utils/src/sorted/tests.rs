use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
};

use super::{SortedMap, SortedSet};

/// A fixed sequence of small numbers with many repeats, in no order.
fn numbers() -> impl Iterator<Item = u32> {
    (0..400u32).map(|n| n.wrapping_mul(2_654_435_761) >> 26)
}

fn assert_same(map: &SortedMap<u32, u32>, model: &BTreeMap<u32, u32>) {
    assert!(map.iter().eq(model.iter()));
    assert!(map.iter().rev().eq(model.iter().rev()));
    assert_eq!((map.len(), map.is_empty()), (model.len(), model.is_empty()));
}

#[test]
fn map_behaves_like_a_btree_map() {
    let (mut map, mut model) = (SortedMap::new(), BTreeMap::new());
    for (step, key) in numbers().enumerate() {
        let value = step as u32;
        match step % 4 {
            0 => assert_eq!(map.insert(key, value), model.insert(key, value)),
            1 => assert_eq!(map.remove(&key), model.remove(&key)),
            2 => assert_eq!(
                map.entry(key).and_modify(|old| *old += 1).or_insert(value),
                model
                    .entry(key)
                    .and_modify(|old| *old += 1)
                    .or_insert(value)
            ),
            _ => assert_eq!(map.get_mut(&key), model.get_mut(&key)),
        }
        assert_eq!(map.get(&key), model.get(&key));
        assert_eq!(map.contains_key(&key), model.contains_key(&key));
        assert_same(&map, &model);
    }
    map.retain(|key, _| key % 3 == 0);
    model.retain(|key, _| key % 3 == 0);
    assert_same(&map, &model);
}

#[test]
fn map_ranges_match_a_btree_map() {
    let entries = || numbers().step_by(9).map(|key| (key, key));
    let (mut map, mut model) = (
        entries().collect::<SortedMap<_, _>>(),
        entries().collect::<BTreeMap<_, _>>(),
    );
    for low in 0..64 {
        for high in low + 1..65 {
            let range = (Bound::Excluded(low), Bound::Included(high));
            assert!(map.range(low..high).eq(model.range(low..high)));
            assert!(map.range(range).eq(model.range(range)));
            assert!(map.range_mut(low..).eq(model.range_mut(low..)));
        }
    }
}

#[test]
fn set_behaves_like_a_btree_set() {
    let (mut set, mut model) = (SortedSet::new(), BTreeSet::new());
    for (step, value) in numbers().enumerate() {
        if step % 3 == 0 {
            assert_eq!(set.remove(&value), model.remove(&value));
        } else {
            assert_eq!(set.insert(value), model.insert(value));
        }
        assert_eq!(set.contains(&value), model.contains(&value));
        assert!(set.iter().eq(model.iter()));
    }
    let (other, other_model) = (
        (0..30).collect::<SortedSet<_>>(),
        (0..30).collect::<BTreeSet<_>>(),
    );
    assert!(set.difference(&other).eq(model.difference(&other_model)));
    assert!(set.range(10..40).eq(model.range(10..40)));
}
