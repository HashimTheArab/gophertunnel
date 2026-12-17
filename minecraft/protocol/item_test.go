package protocol

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestItemEntrySlotCapabilities(t *testing.T) {
	boolPtr := func(value bool) *bool { return &value }
	uint8Ptr := func(value uint8) *uint8 { return &value }
	tests := []struct {
		name       string
		components map[string]any
		allow      *bool
		armor      *uint8
	}{
		{name: "absent"},
		{
			name:       "explicit false",
			components: map[string]any{"item_properties": map[string]any{"allow_off_hand": false}},
			allow:      boolPtr(false),
		},
		{name: "bool", components: map[string]any{"minecraft:allow_off_hand": true}, allow: boolPtr(true)},
		{name: "uint8", components: map[string]any{"minecraft:allow_off_hand": uint8(1)}, allow: boolPtr(true)},
		{name: "int8", components: map[string]any{"minecraft:allow_off_hand": int8(0)}, allow: boolPtr(false)},
		{name: "int32", components: map[string]any{"minecraft:allow_off_hand": int32(1)}, allow: boolPtr(true)},
		{
			name:       "component value",
			components: map[string]any{"minecraft:allow_off_hand": map[string]any{"value": int8(1)}},
			allow:      boolPtr(true),
		},
		{
			name: "namespaced precedence",
			components: map[string]any{
				"item_properties":          map[string]any{"allow_off_hand": false},
				"minecraft:allow_off_hand": map[string]any{"value": int8(1)},
			},
			allow: boolPtr(true),
		},
		{name: "malformed permission", components: map[string]any{"minecraft:allow_off_hand": "true"}},
		{name: "head", components: wearableComponents("slot.armor.head"), armor: uint8Ptr(0)},
		{name: "chest", components: wearableComponents("slot.armor.chest"), armor: uint8Ptr(1)},
		{name: "legs", components: wearableComponents("slot.armor.legs"), armor: uint8Ptr(2)},
		{name: "feet", components: wearableComponents("slot.armor.feet"), armor: uint8Ptr(3)},
		{name: "body", components: wearableComponents("slot.armor.body"), armor: uint8Ptr(4)},
		{name: "numeric head", components: wearableComponents(int32(2)), armor: uint8Ptr(0)},
		{name: "numeric body", components: wearableComponents(uint32(6)), armor: uint8Ptr(4)},
		{name: "malformed wearable", components: wearableComponents("slot.weapon.mainhand")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry := ItemEntry{}
			if test.components != nil {
				entry.Data = map[string]any{"components": test.components}
			}
			caps := entry.SlotCapabilities()
			allow, hasAllow := caps.AllowOffHand.Value()
			if hasAllow != (test.allow != nil) || test.allow != nil && allow != *test.allow {
				t.Fatalf("AllowOffHand = %v, %t; want %v", allow, hasAllow, test.allow)
			}
			armor, hasArmor := caps.ArmorSlot.Value()
			if hasArmor != (test.armor != nil) || test.armor != nil && armor != *test.armor {
				t.Fatalf("ArmorSlot = %v, %t; want %v", armor, hasArmor, test.armor)
			}
		})
	}
}

func TestItemEntryMaxStackSize(t *testing.T) {
	for _, test := range []struct {
		name       string
		components map[string]any
		want       int
	}{
		{"absent", nil, 0},
		{"wearable default", map[string]any{"item_properties": map[string]any{"max_stack_size": int32(1)}}, 1},
		{"legacy", map[string]any{"minecraft:max_stack_size": int32(16)}, 16},
		{"wrapped", map[string]any{"minecraft:max_stack_size": map[string]any{"value": uint8(16)}}, 16},
		{"resolved property wins", map[string]any{
			"item_properties":          map[string]any{"max_stack_size": int32(16)},
			"minecraft:max_stack_size": map[string]any{"value": uint8(1)},
		}, 16},
		{"invalid property", map[string]any{
			"item_properties":          map[string]any{"max_stack_size": int32(-1)},
			"minecraft:max_stack_size": int32(16),
		}, 16},
		{"too large", map[string]any{"minecraft:max_stack_size": int32(65)}, 0},
		{"wrapped too large", map[string]any{"minecraft:max_stack_size": map[string]any{"value": uint8(65)}}, 0},
		{"wrong type", map[string]any{"minecraft:max_stack_size": map[string]any{"value": "16"}}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			entry := ItemEntry{Data: map[string]any{"components": test.components}}
			if got := entry.MaxStackSize(); got != test.want {
				t.Fatalf("MaxStackSize = %d, want %d", got, test.want)
			}
		})
	}
}

func TestItemEntryFoodUseDuration(t *testing.T) {
	modifiers := func(duration any) map[string]any {
		return map[string]any{
			"item_properties":         map[string]any{"use_duration": int32(32)},
			"minecraft:use_modifiers": map[string]any{"use_duration": duration},
			"minecraft:use_duration":  int32(64),
		}
	}
	for _, test := range []struct {
		name       string
		version    int32
		components map[string]any
		notFood    bool
		want       int32
	}{
		{name: "absent"},
		{name: "legacy", components: map[string]any{"minecraft:use_duration": int32(16)}, want: 16},
		{name: "legacy ignores data-driven fields", components: modifiers(float32(1)), want: 64},
		{name: "no version", version: ItemEntryVersionNone, components: modifiers(float32(1)), want: 64},
		{name: "legacy negative", components: map[string]any{"minecraft:use_duration": int32(-1)}},
		{name: "legacy wrong type", components: map[string]any{"minecraft:use_duration": float32(32)}},
		{
			name: "item properties", version: ItemEntryVersionDataDriven, want: 32,
			components: map[string]any{
				"item_properties":        map[string]any{"use_duration": int32(32)},
				"minecraft:use_duration": int32(64),
			},
		},
		{
			name: "negative item properties", version: ItemEntryVersionDataDriven,
			components: map[string]any{"item_properties": map[string]any{"use_duration": int32(-1)}},
		},
		{name: "modifiers override", version: ItemEntryVersionDataDriven, components: modifiers(float32(1.6)), want: 32},
		{name: "float32 rounding", version: ItemEntryVersionDataDriven, components: modifiers(float32(0.7)), want: 14},
		{name: "truncates", version: ItemEntryVersionDataDriven, components: modifiers(float32(0.04))},
		{name: "modifiers without duration", version: ItemEntryVersionDataDriven, components: modifiers(nil)},
		{name: "negative", version: ItemEntryVersionDataDriven, components: modifiers(float32(-1))},
		{name: "not a number", version: ItemEntryVersionDataDriven, components: modifiers(float32(math.NaN()))},
		{name: "infinite", version: ItemEntryVersionDataDriven, components: modifiers(float32(math.Inf(1)))},
		{name: "out of range", version: ItemEntryVersionDataDriven, components: modifiers(float32(1 << 31))},
		{name: "spear", version: ItemEntryVersionDataDriven, components: modifiers(float32(72000)), notFood: true},
		{name: "camera", components: map[string]any{"minecraft:use_duration": int32(100000)}, notFood: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			entry := ItemEntry{Version: test.version}
			if test.components != nil {
				if !test.notFood {
					test.components["minecraft:food"] = map[string]any{"nutrition": int32(4)}
				}
				entry.Data = map[string]any{"components": test.components}
			}
			if got := entry.FoodUseDuration(); got != test.want {
				t.Fatalf("FoodUseDuration = %d, want %d", got, test.want)
			}
		})
	}
}

func TestItemEntryTags(t *testing.T) {
	for _, test := range []struct {
		name       string
		components map[string]any
		want       []string
	}{
		{name: "absent"},
		{name: "no tags", components: map[string]any{"item_properties": map[string]any{}}},
		{
			name:       "tags component",
			components: map[string]any{"minecraft:tags": map[string]any{"tags": []any{"minecraft:is_tool", "minecraft:is_sword"}}},
			want:       []string{"minecraft:is_tool", "minecraft:is_sword"},
		},
		{name: "item tags", components: map[string]any{"item_tags": []any{"minecraft:is_food"}}, want: []string{"minecraft:is_food"}},
		{
			name: "both lists merge without repeats",
			components: map[string]any{
				"minecraft:tags": map[string]any{"tags": []any{"minecraft:is_food"}},
				"item_tags":      []any{"minecraft:is_food", "minecraft:is_meat"},
			},
			want: []string{"minecraft:is_food", "minecraft:is_meat"},
		},
		{
			name: "wrong types",
			components: map[string]any{
				"minecraft:tags": map[string]any{"tags": []any{int32(1), "", "minecraft:is_axe"}},
				"item_tags":      "minecraft:is_sword",
			},
			want: []string{"minecraft:is_axe"},
		},
		{name: "tags component not a compound", components: map[string]any{"minecraft:tags": []any{"minecraft:is_sword"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			entry := ItemEntry{}
			if test.components != nil {
				entry.Data = map[string]any{"components": test.components}
			}
			if got := entry.Tags(); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("Tags = %q, want %q", got, test.want)
			}
		})
	}
}

func TestItemEntryTagsScalesLinearly(t *testing.T) {
	const n = 200_000
	values := make([]any, n)
	for i := range values {
		values[i] = fmt.Sprintf("custom:tag_%d", i)
	}
	entry := ItemEntry{Data: map[string]any{"components": map[string]any{"item_tags": values}}}
	start := time.Now()
	tags := entry.Tags()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Tags took %v for %d distinct tags", elapsed, n)
	}
	if len(tags) != n || tags[0] != "custom:tag_0" || tags[n-1] != fmt.Sprintf("custom:tag_%d", n-1) {
		t.Fatalf("Tags returned %d tags out of order", len(tags))
	}
}

func wearableComponents(slot any) map[string]any {
	return map[string]any{"minecraft:wearable": map[string]any{"slot": slot}}
}

// The reducer key packs the input as id << 16 | aux; decoding must recover the same item.
func TestMaterialReducerInputKeyRoundTrip(t *testing.T) {
	for _, item := range []ItemType{
		{NetworkID: 1},
		{NetworkID: 5, MetadataValue: 3},
		{NetworkID: 300, MetadataValue: 0x7fff},
		{NetworkID: 0x7fff, MetadataValue: 0xffff},
		{NetworkID: -5, MetadataValue: 2},
	} {
		in := MaterialReducer{InputItem: item, Outputs: []MaterialReducerOutput{{NetworkID: 7, Count: 2}}}
		buf := new(bytes.Buffer)
		NewWriter(buf, 0).MaterialReducer(&in)

		var key int32
		NewReader(bytes.NewReader(buf.Bytes()), 0, false).Varint32(&key)
		if want := item.NetworkID<<16 | int32(item.MetadataValue); key != want {
			t.Fatalf("%+v: key = %#x, want %#x", item, key, want)
		}

		var out MaterialReducer
		NewReader(bytes.NewReader(buf.Bytes()), 0, false).MaterialReducer(&out)
		if out.InputItem != item || len(out.Outputs) != 1 || out.Outputs[0] != in.Outputs[0] {
			t.Fatalf("decoded %+v, want %+v", out, in)
		}
	}
}

func TestStackRequestItem_ItemStackPreservesEveryWireField(t *testing.T) {
	result := StackRequestItem{Identifier: "minecraft:stone", MetadataValue: 7, BlockRuntimeID: 123, Count: 4, NBTData: map[string]any{"custom": "value"}, CanBePlacedOn: []string{"minecraft:grass"}, CanBreak: []string{"minecraft:dirt"}, BlockingTick: 45}
	stack := result.ItemStack(917)
	if stack.NetworkID != 917 {
		t.Fatalf("palette network ID=%d", stack.NetworkID)
	}
	// Compare every shared descriptor field so future wire fields cannot silently
	// disappear in this conversion. Identifier is intentionally palette-resolved.
	typ, src, dst := reflect.TypeOf(result), reflect.ValueOf(result), reflect.ValueOf(stack)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "Identifier" {
			continue
		}
		got := dst.FieldByName(name)
		if !got.IsValid() || !reflect.DeepEqual(src.Field(i).Interface(), got.Interface()) {
			t.Errorf("descriptor field %s lost", name)
		}
	}
}

func TestItemStack_StackRequestItemPreservesEveryWireField(t *testing.T) {
	stack := ItemStack{ItemType: ItemType{NetworkID: 917, MetadataValue: 7}, BlockRuntimeID: 123, Count: 4, NBTData: map[string]any{"custom": "value"}, CanBePlacedOn: []string{"minecraft:grass"}, CanBreak: []string{"minecraft:dirt"}, BlockingTick: 45}
	result := stack.StackRequestItem("minecraft:stone")
	if result.Identifier != "minecraft:stone" {
		t.Fatalf("identifier=%q", result.Identifier)
	}
	if !reflect.DeepEqual(result.ItemStack(stack.NetworkID), stack) {
		t.Fatalf("round trip = %#v; want %#v", result.ItemStack(stack.NetworkID), stack)
	}
	// Every descriptor field other than the identifier must come from the stack,
	// so a new wire field cannot silently disappear in this conversion.
	typ, dst, src := reflect.TypeOf(result), reflect.ValueOf(result), reflect.ValueOf(stack)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "Identifier" {
			continue
		}
		got := src.FieldByName(name)
		if !got.IsValid() || !reflect.DeepEqual(dst.Field(i).Interface(), got.Interface()) {
			t.Errorf("stack field %s lost", name)
		}
	}
}
