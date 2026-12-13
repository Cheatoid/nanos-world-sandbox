Package.Require("Lamp.lua")

-- A Bulb Lamp hanging on a cable, with a random color: kept with its old arguments for the packages that spawn it (the Playground map)
RopeLight = Lamp.Inherit("RopeLight")

ConfigureSpawnLimits("RopeLight", "Rope Lights", RopeLight.GetCount, "max_rope_lights")

-- Handles both direct instantiation (from guns/scripts) and SpawnMenu instantiation
function RopeLight:Constructor(spawn_location, arg2, arg3, arg4, arg5, arg6)
	local rotation = nil
	local attach_to_entity = nil
	local relative_location = nil
	local cable_length = 100

	-- Detect if called by SpawnMenu (args: location, rotation, tab, id, player)
	-- vs Direct Call (args: location, rel_loc, rel_rot, direction, entity, cable_len)
	if type(arg2) == "table" and arg2.Pitch ~= nil then
		-- Likely SpawnMenu call: arg2 is Rotator
		rotation = arg2 + Rotator(90, 0, 0)
	else
		-- Likely Direct call: arg2 is relative_location, arg3 is relative_rotation, arg4 is direction
		relative_location = arg2
		local direction = arg4
		if direction then
			rotation = direction:ToOrientationRotator() + Rotator(90, 0, 0)
		end
		attach_to_entity = arg5
		cable_length = arg6 or 100
	end

	if not rotation then
		rotation = Rotator(90, 0, 0) -- Default fallback
	end

	Lamp.Constructor(self, spawn_location, rotation, nil, nil, nil, "Bulb", Color.RandomPalette(false))

	if attach_to_entity then
		self:Hang(attach_to_entity, relative_location, cable_length)
	end
end
